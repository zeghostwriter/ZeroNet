//! Canonical ZeroNet Engine Catalog — single source of truth shared across
//! core orchestration, desktop, and mobile clients.
//!
//! Total variants: **31** (`Auto` meta + **30** concrete engines =
//! **25** visible manual rows + **5** folded chain/variant engines).

use serde::{Deserialize, Serialize};
use zero_config::firewall::FirewallEngine;

/// Exact canonical engine identifier matching `mobile-engines-ui` 1:1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineId {
    // Meta
    Auto,
    // 25 visible manual rows (1..=25)
    V2Multi,
    Zray,
    MasqueEdge,
    Wireguard,
    Warp,
    Psiphon,
    Direct,
    Cloudflare,
    Tor,
    Snowflake,
    Opera,
    Fluxcore,
    Openrung,
    Sstp,
    Openvpn,
    Amnezia,
    Outline,
    Quic,
    Naive,
    Shadowtls,
    Mtproto,
    Dnstt,
    Lantern,
    Geph,
    Urnetwork,
    // 5 folded (4 chains + 1 folded variant) (26..=30)
    WarpPsiphon,
    DirectTor,
    DirectPsiphon,
    DirectUrnetwork,
    Unbounded,
}

impl EngineId {
    /// All 31 variants including [`Self::Auto`].
    pub const ALL: [EngineId; 31] = [
        Self::Auto,
        Self::V2Multi,
        Self::Zray,
        Self::MasqueEdge,
        Self::Wireguard,
        Self::Warp,
        Self::Psiphon,
        Self::Direct,
        Self::Cloudflare,
        Self::Tor,
        Self::Snowflake,
        Self::Opera,
        Self::Fluxcore,
        Self::Openrung,
        Self::Sstp,
        Self::Openvpn,
        Self::Amnezia,
        Self::Outline,
        Self::Quic,
        Self::Naive,
        Self::Shadowtls,
        Self::Mtproto,
        Self::Dnstt,
        Self::Lantern,
        Self::Geph,
        Self::Urnetwork,
        Self::WarpPsiphon,
        Self::DirectTor,
        Self::DirectPsiphon,
        Self::DirectUrnetwork,
        Self::Unbounded,
    ];

    /// All 30 concrete engines (excludes [`Self::Auto`]).
    pub const CONCRETE: [EngineId; 30] = [
        Self::V2Multi,
        Self::Zray,
        Self::MasqueEdge,
        Self::Wireguard,
        Self::Warp,
        Self::Psiphon,
        Self::Direct,
        Self::Cloudflare,
        Self::Tor,
        Self::Snowflake,
        Self::Opera,
        Self::Fluxcore,
        Self::Openrung,
        Self::Sstp,
        Self::Openvpn,
        Self::Amnezia,
        Self::Outline,
        Self::Quic,
        Self::Naive,
        Self::Shadowtls,
        Self::Mtproto,
        Self::Dnstt,
        Self::Lantern,
        Self::Geph,
        Self::Urnetwork,
        Self::WarpPsiphon,
        Self::DirectTor,
        Self::DirectPsiphon,
        Self::DirectUrnetwork,
        Self::Unbounded,
    ];

    /// The 25 visible manual rows displayed in the Engines screen.
    pub const VISIBLE_MANUAL: [EngineId; 25] = [
        Self::V2Multi,
        Self::Zray,
        Self::MasqueEdge,
        Self::Wireguard,
        Self::Warp,
        Self::Psiphon,
        Self::Direct,
        Self::Cloudflare,
        Self::Tor,
        Self::Snowflake,
        Self::Opera,
        Self::Fluxcore,
        Self::Openrung,
        Self::Sstp,
        Self::Openvpn,
        Self::Amnezia,
        Self::Outline,
        Self::Quic,
        Self::Naive,
        Self::Shadowtls,
        Self::Mtproto,
        Self::Dnstt,
        Self::Lantern,
        Self::Geph,
        Self::Urnetwork,
    ];

    /// The 5 folded engines (4 chains + `Unbounded` folded under `Lantern`).
    pub const FOLDED: [EngineId; 5] = [
        Self::WarpPsiphon,
        Self::DirectTor,
        Self::DirectPsiphon,
        Self::DirectUrnetwork,
        Self::Unbounded,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::V2Multi => "v2_multi",
            Self::Zray => "zray",
            Self::MasqueEdge => "masque_edge",
            Self::Wireguard => "wireguard",
            Self::Warp => "warp",
            Self::Psiphon => "psiphon",
            Self::Direct => "direct",
            Self::Cloudflare => "cloudflare",
            Self::Tor => "tor",
            Self::Snowflake => "snowflake",
            Self::Opera => "opera",
            Self::Fluxcore => "fluxcore",
            Self::Openrung => "openrung",
            Self::Sstp => "sstp",
            Self::Openvpn => "openvpn",
            Self::Amnezia => "amnezia",
            Self::Outline => "outline",
            Self::Quic => "quic",
            Self::Naive => "naive",
            Self::Shadowtls => "shadowtls",
            Self::Mtproto => "mtproto",
            Self::Dnstt => "dnstt",
            Self::Lantern => "lantern",
            Self::Geph => "geph",
            Self::Urnetwork => "urnetwork",
            Self::WarpPsiphon => "warp_psiphon",
            Self::DirectTor => "direct_tor",
            Self::DirectPsiphon => "direct_psiphon",
            Self::DirectUrnetwork => "direct_urnetwork",
            Self::Unbounded => "unbounded",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let key = raw.trim().to_ascii_lowercase();
        Self::ALL.into_iter().find(|id| id.as_str() == key)
    }

    pub fn is_auto(self) -> bool {
        self == Self::Auto
    }

    pub fn is_folded(self) -> bool {
        Self::FOLDED.contains(&self)
    }

    pub fn meta(self) -> EngineMeta {
        match self {
            Self::Auto => EngineMeta {
                id: self,
                number: 0,
                title: "Auto",
                subtitle: "Smart automatic engine selection and failover",
                category: EngineCategory::Meta,
                support_tier: SupportTier::NativeFull,
                core_group: "meta",
                is_slow_start: false,
                default_included_in_auto: false,
                smart_raceable: false,
                timeout_ms: 0,
                folded_under: None,
                firewall_engine: None,
                requires_input: false,
            },
            Self::V2Multi => EngineMeta {
                id: self,
                number: 1,
                title: "V2 Multi",
                subtitle: "sing-box/Clash/URI multi-protocol, fragment, mux, noise",
                category: EngineCategory::Config,
                support_tier: SupportTier::NativeFull,
                core_group: "v2",
                is_slow_start: false,
                default_included_in_auto: true,
                smart_raceable: true,
                timeout_ms: 15_000,
                folded_under: None,
                firewall_engine: Some(FirewallEngine::V2),
                requires_input: false,
            },
            Self::Zray => EngineMeta {
                id: self,
                number: 2,
                title: "Zray",
                subtitle: "VLESS, VMess, Trojan, SS/2022, AnyTLS, REALITY, XHTTP, uTLS",
                category: EngineCategory::Config,
                support_tier: SupportTier::NativeFull,
                core_group: "zray",
                is_slow_start: false,
                default_included_in_auto: true,
                smart_raceable: true,
                timeout_ms: 15_000,
                folded_under: None,
                firewall_engine: Some(FirewallEngine::V2),
                requires_input: false,
            },
            Self::MasqueEdge => EngineMeta {
                id: self,
                number: 3,
                title: "MASQUE Edge",
                subtitle: "MASQUE H2/H3 & edge anti-filter, Firefox/CF style",
                category: EngineCategory::Builtin,
                support_tier: SupportTier::NativeFull,
                core_group: "masque",
                is_slow_start: false,
                default_included_in_auto: true,
                smart_raceable: true,
                timeout_ms: 18_000,
                folded_under: None,
                firewall_engine: Some(FirewallEngine::Masque),
                requires_input: false,
            },
            Self::Wireguard => EngineMeta {
                id: self,
                number: 4,
                title: "WireGuard",
                subtitle: "WireGuard & junk-packet tweaks, .conf/QR",
                category: EngineCategory::Config,
                support_tier: SupportTier::NativeFull,
                core_group: "wg",
                is_slow_start: false,
                default_included_in_auto: false,
                smart_raceable: false,
                timeout_ms: 15_000,
                folded_under: None,
                firewall_engine: None,
                requires_input: true,
            },
            Self::Warp => EngineMeta {
                id: self,
                number: 5,
                title: "Cloudflare WARP",
                subtitle: "WireGuard / MASQUE H2 & H3",
                category: EngineCategory::Builtin,
                support_tier: SupportTier::NativeFull,
                core_group: "warp",
                is_slow_start: false,
                default_included_in_auto: true,
                smart_raceable: true,
                timeout_ms: 20_000,
                folded_under: None,
                firewall_engine: Some(FirewallEngine::Masque),
                requires_input: false,
            },
            Self::Psiphon => EngineMeta {
                id: self,
                number: 6,
                title: "Psiphon",
                subtitle: "Built-in Rust Psiphon, OSSH/TLS-OSSH/meek",
                category: EngineCategory::Builtin,
                support_tier: SupportTier::NativeFull,
                core_group: "psiphon",
                is_slow_start: true,
                default_included_in_auto: true,
                smart_raceable: true,
                timeout_ms: 45_000,
                folded_under: None,
                firewall_engine: None,
                requires_input: false,
            },
            Self::Direct => EngineMeta {
                id: self,
                number: 7,
                title: "Direct DPI",
                subtitle: "Serverless ClientHello shaping s01–s12 & adaptive bypass",
                category: EngineCategory::Stealth,
                support_tier: SupportTier::NativeFull,
                core_group: "direct",
                is_slow_start: false,
                default_included_in_auto: true,
                smart_raceable: true,
                timeout_ms: 18_000,
                folded_under: None,
                firewall_engine: Some(FirewallEngine::Direct),
                requires_input: false,
            },
            Self::Cloudflare => EngineMeta {
                id: self,
                number: 8,
                title: "Cloudflare",
                subtitle: "Worker VLESS/WS/XHTTP, clean IP, WARP",
                category: EngineCategory::Config,
                support_tier: SupportTier::NativeFull,
                core_group: "zray",
                is_slow_start: false,
                default_included_in_auto: true,
                smart_raceable: true,
                timeout_ms: 18_000,
                folded_under: None,
                firewall_engine: Some(FirewallEngine::Cloudflare),
                requires_input: false,
            },
            Self::Tor => EngineMeta {
                id: self,
                number: 9,
                title: "Tor + WebTunnel",
                subtitle: "Embedded Arti Tor + WebTunnel bridges",
                category: EngineCategory::Stealth,
                support_tier: SupportTier::NativeFull,
                core_group: "tor",
                is_slow_start: true,
                default_included_in_auto: true,
                smart_raceable: false,
                timeout_ms: 60_000,
                folded_under: None,
                firewall_engine: Some(FirewallEngine::Tor),
                requires_input: false,
            },
            Self::Snowflake => EngineMeta {
                id: self,
                number: 10,
                title: "Tor Snowflake",
                subtitle: "Volunteer bridge fronting & PT",
                category: EngineCategory::Stealth,
                support_tier: SupportTier::NativeFull,
                core_group: "tor",
                is_slow_start: true,
                default_included_in_auto: true,
                smart_raceable: false,
                timeout_ms: 75_000,
                folded_under: None,
                firewall_engine: Some(FirewallEngine::Snowflake),
                requires_input: false,
            },
            Self::Opera => EngineMeta {
                id: self,
                number: 11,
                title: "Opera Proxy",
                subtitle: "HTTPS CONNECT proxy, regions EU/AS/AM, fake SNI",
                category: EngineCategory::Builtin,
                support_tier: SupportTier::NativeFull,
                core_group: "opera",
                is_slow_start: false,
                default_included_in_auto: true,
                smart_raceable: true,
                timeout_ms: 20_000,
                folded_under: None,
                firewall_engine: Some(FirewallEngine::Opera),
                requires_input: false,
            },
            Self::Fluxcore => EngineMeta {
                id: self,
                number: 12,
                title: "Fluxcore",
                subtitle: "WireGuard / AmneziaWG / WG-TLS",
                category: EngineCategory::Builtin,
                support_tier: SupportTier::NativeFull,
                core_group: "wg",
                is_slow_start: false,
                default_included_in_auto: true,
                smart_raceable: true,
                timeout_ms: 20_000,
                folded_under: None,
                firewall_engine: None,
                requires_input: false,
            },
            Self::Openrung => EngineMeta {
                id: self,
                number: 13,
                title: "OpenRung",
                subtitle: "uTLS-shaped relay transport",
                category: EngineCategory::Relay,
                support_tier: SupportTier::BridgeAdapter,
                core_group: "openrung",
                is_slow_start: false,
                default_included_in_auto: false,
                smart_raceable: false,
                timeout_ms: 25_000,
                folded_under: None,
                firewall_engine: None,
                requires_input: false,
            },
            Self::Sstp => EngineMeta {
                id: self,
                number: 14,
                title: "SSTP Proxy",
                subtitle: "MS-SSTP over TLS, custom SNI, PPP framing",
                category: EngineCategory::Relay,
                support_tier: SupportTier::NativeFull,
                core_group: "sstp",
                is_slow_start: false,
                default_included_in_auto: true,
                smart_raceable: true,
                timeout_ms: 25_000,
                folded_under: None,
                firewall_engine: Some(FirewallEngine::Sstp),
                requires_input: false,
            },
            Self::Openvpn => EngineMeta {
                id: self,
                number: 15,
                title: "OpenVPN",
                subtitle: ".ovpn profiles & VPN Gate list",
                category: EngineCategory::Pool,
                support_tier: SupportTier::NativeFull,
                core_group: "openvpn",
                is_slow_start: true,
                default_included_in_auto: true,
                smart_raceable: false,
                timeout_ms: 40_000,
                folded_under: None,
                firewall_engine: None,
                requires_input: false,
            },
            Self::Amnezia => EngineMeta {
                id: self,
                number: 16,
                title: "AmneziaWG",
                subtitle: "Obfuscated WireGuard Jc/Jmin/Jmax/S1/S2/H1–H4",
                category: EngineCategory::Config,
                support_tier: SupportTier::NativeFull,
                core_group: "wg",
                is_slow_start: false,
                default_included_in_auto: false,
                smart_raceable: false,
                timeout_ms: 18_000,
                folded_under: None,
                firewall_engine: None,
                requires_input: false,
            },
            Self::Outline => EngineMeta {
                id: self,
                number: 17,
                title: "Outline",
                subtitle: "Shadowsocks + prefix obfuscation & ssconf://",
                category: EngineCategory::Config,
                support_tier: SupportTier::NativeFull,
                core_group: "zray",
                is_slow_start: false,
                default_included_in_auto: false,
                smart_raceable: false,
                timeout_ms: 15_000,
                folded_under: None,
                firewall_engine: None,
                requires_input: false,
            },
            Self::Quic => EngineMeta {
                id: self,
                number: 18,
                title: "Hysteria2 / TUIC",
                subtitle: "QUIC/H3, Salamander, Juicity pin",
                category: EngineCategory::Config,
                support_tier: SupportTier::NativeFull,
                core_group: "quic",
                is_slow_start: false,
                default_included_in_auto: false,
                smart_raceable: false,
                timeout_ms: 18_000,
                folded_under: None,
                firewall_engine: Some(FirewallEngine::Quic),
                requires_input: true,
            },
            Self::Naive => EngineMeta {
                id: self,
                number: 19,
                title: "NaiveProxy",
                subtitle: "HTTP/2 CONNECT padded stealth proxy",
                category: EngineCategory::Stealth,
                support_tier: SupportTier::NativeFull,
                core_group: "naive",
                is_slow_start: false,
                default_included_in_auto: false,
                smart_raceable: false,
                timeout_ms: 20_000,
                folded_under: None,
                firewall_engine: None,
                requires_input: false,
            },
            Self::Shadowtls => EngineMeta {
                id: self,
                number: 20,
                title: "ShadowTLS v3",
                subtitle: "TLS handshake mimicry + Shadowsocks",
                category: EngineCategory::Stealth,
                support_tier: SupportTier::NativeFull,
                core_group: "zray",
                is_slow_start: false,
                default_included_in_auto: false,
                smart_raceable: false,
                timeout_ms: 18_000,
                folded_under: None,
                firewall_engine: None,
                requires_input: false,
            },
            Self::Mtproto => EngineMeta {
                id: self,
                number: 21,
                title: "MTProto FakeTLS",
                subtitle: "Telegram FakeTLS proxy plain/dd/ee",
                category: EngineCategory::Stealth,
                support_tier: SupportTier::NativeFull,
                core_group: "mtproto",
                is_slow_start: false,
                default_included_in_auto: false,
                smart_raceable: false,
                timeout_ms: 15_000,
                folded_under: None,
                firewall_engine: None,
                requires_input: false,
            },
            Self::Dnstt => EngineMeta {
                id: self,
                number: 22,
                title: "DNS Tunnel",
                subtitle: "MasterDns + DNSTT Base32/TXT/Noise",
                category: EngineCategory::Stealth,
                support_tier: SupportTier::NativeFull,
                core_group: "dnstt",
                is_slow_start: true,
                default_included_in_auto: false,
                smart_raceable: false,
                timeout_ms: 50_000,
                folded_under: None,
                firewall_engine: Some(FirewallEngine::Dnstt),
                requires_input: true,
            },
            Self::Lantern => EngineMeta {
                id: self,
                number: 23,
                title: "Lantern Config",
                subtitle: "sing-box/Lantern JSON outbounds",
                category: EngineCategory::Config,
                support_tier: SupportTier::NativeFull,
                core_group: "v2",
                is_slow_start: false,
                default_included_in_auto: false,
                smart_raceable: false,
                timeout_ms: 20_000,
                folded_under: None,
                firewall_engine: Some(FirewallEngine::Lantern),
                requires_input: true,
            },
            Self::Geph => EngineMeta {
                id: self,
                number: 24,
                title: "Geph",
                subtitle: "Bridge/adapter; account/exit configuration",
                category: EngineCategory::Relay,
                support_tier: SupportTier::BridgeAdapter,
                core_group: "geph",
                is_slow_start: true,
                default_included_in_auto: false,
                smart_raceable: false,
                timeout_ms: 35_000,
                folded_under: None,
                firewall_engine: None,
                requires_input: true,
            },
            Self::Urnetwork => EngineMeta {
                id: self,
                number: 25,
                title: "URnetwork",
                subtitle: "Bridge/adapter; account/JWT/exit",
                category: EngineCategory::Pool,
                support_tier: SupportTier::BridgeAdapter,
                core_group: "urnetwork",
                is_slow_start: false,
                default_included_in_auto: false,
                smart_raceable: false,
                timeout_ms: 30_000,
                folded_under: None,
                firewall_engine: None,
                requires_input: true,
            },
            Self::WarpPsiphon => EngineMeta {
                id: self,
                number: 26,
                title: "WARP → Psiphon",
                subtitle: "Psiphon exit chained inside Cloudflare WARP",
                category: EngineCategory::Chain,
                support_tier: SupportTier::NativeChain,
                core_group: "psiphon",
                is_slow_start: true,
                default_included_in_auto: true,
                smart_raceable: false,
                timeout_ms: 55_000,
                folded_under: Some(Self::Warp),
                firewall_engine: Some(FirewallEngine::Masque),
                requires_input: false,
            },
            Self::DirectTor => EngineMeta {
                id: self,
                number: 27,
                title: "Direct → Tor",
                subtitle: "Tor chained over Direct DPI shaping",
                category: EngineCategory::Chain,
                support_tier: SupportTier::NativeChain,
                core_group: "tor",
                is_slow_start: true,
                default_included_in_auto: true,
                smart_raceable: false,
                timeout_ms: 65_000,
                folded_under: Some(Self::Tor),
                firewall_engine: Some(FirewallEngine::Tor),
                requires_input: false,
            },
            Self::DirectPsiphon => EngineMeta {
                id: self,
                number: 28,
                title: "Direct → Psiphon",
                subtitle: "Psiphon chained over Direct DPI shaping",
                category: EngineCategory::Chain,
                support_tier: SupportTier::NativeChain,
                core_group: "psiphon",
                is_slow_start: true,
                default_included_in_auto: true,
                smart_raceable: false,
                timeout_ms: 55_000,
                folded_under: Some(Self::Psiphon),
                firewall_engine: Some(FirewallEngine::Direct),
                requires_input: false,
            },
            Self::DirectUrnetwork => EngineMeta {
                id: self,
                number: 29,
                title: "Direct → URnetwork",
                subtitle: "URnetwork chained over Direct DPI shaping",
                category: EngineCategory::Chain,
                support_tier: SupportTier::BridgeAdapter,
                core_group: "urnetwork",
                is_slow_start: false,
                default_included_in_auto: false,
                smart_raceable: false,
                timeout_ms: 35_000,
                folded_under: Some(Self::Urnetwork),
                firewall_engine: Some(FirewallEngine::Direct),
                requires_input: true,
            },
            Self::Unbounded => EngineMeta {
                id: self,
                number: 30,
                title: "Unbounded",
                subtitle: "Unbounded outbound variant folded under Lantern",
                category: EngineCategory::Config,
                support_tier: SupportTier::BridgeAdapter,
                core_group: "v2",
                is_slow_start: false,
                default_included_in_auto: false,
                smart_raceable: false,
                timeout_ms: 25_000,
                folded_under: Some(Self::Lantern),
                firewall_engine: Some(FirewallEngine::Lantern),
                requires_input: true,
            },
        }
    }
}

/// Logical grouping category for engine filters and UI display.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineCategory {
    Builtin,
    Config,
    Stealth,
    Relay,
    Pool,
    Chain,
    Meta,
}

/// Honest implementation tier for each engine entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupportTier {
    NativeFull,
    NativeChain,
    BridgeAdapter,
}

/// Static catalog metadata for a single [`EngineId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineMeta {
    pub id: EngineId,
    pub number: u8,
    pub title: &'static str,
    pub subtitle: &'static str,
    pub category: EngineCategory,
    pub support_tier: SupportTier,
    /// Shared backend group used by Smart Race to avoid conflicting dials.
    pub core_group: &'static str,
    pub is_slow_start: bool,
    pub default_included_in_auto: bool,
    pub smart_raceable: bool,
    pub timeout_ms: u64,
    pub folded_under: Option<EngineId>,
    pub firewall_engine: Option<FirewallEngine>,
    pub requires_input: bool,
}

/// Folded chain/variant toggles owned by their base engines' detail pages.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ChainOptions {
    pub warp_psiphon: bool,
    pub direct_tor: bool,
    pub direct_psiphon: bool,
    pub direct_urnetwork: bool,
    pub unbounded: bool,
}

/// Resolve the effective concrete [`EngineId`] after applying folded chain toggles.
pub fn resolve_effective_engine(base: EngineId, chains: &ChainOptions) -> EngineId {
    match base {
        EngineId::Warp if chains.warp_psiphon => EngineId::WarpPsiphon,
        EngineId::Psiphon if chains.direct_psiphon => EngineId::DirectPsiphon,
        EngineId::Tor if chains.direct_tor => EngineId::DirectTor,
        EngineId::Urnetwork if chains.direct_urnetwork => EngineId::DirectUrnetwork,
        EngineId::Lantern if chains.unbounded => EngineId::Unbounded,
        EngineId::Direct => {
            if chains.direct_tor {
                EngineId::DirectTor
            } else if chains.direct_psiphon {
                EngineId::DirectPsiphon
            } else if chains.direct_urnetwork {
                EngineId::DirectUrnetwork
            } else {
                EngineId::Direct
            }
        }
        other => other,
    }
}

/// Smart helpers and tools shown alongside the engine list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmartTool {
    Flux,
    CleanIp,
    GameDns,
    ManualFirewall,
    Catalog,
}

impl SmartTool {
    pub const ALL: [SmartTool; 5] = [
        Self::Flux,
        Self::CleanIp,
        Self::GameDns,
        Self::ManualFirewall,
        Self::Catalog,
    ];

    pub fn descriptor(self) -> SmartToolDescriptor {
        match self {
            Self::Flux => SmartToolDescriptor {
                id: self,
                title: "Flux",
                subtitle: "Smart route racing with per-network memory",
            },
            Self::CleanIp => SmartToolDescriptor {
                id: self,
                title: "Clean IP scanner",
                subtitle: "Find low-latency edge IPs for CDN and Worker routes",
            },
            Self::GameDns => SmartToolDescriptor {
                id: self,
                title: "Game DNS",
                subtitle: "Latency-ranked gaming DNS racer and local UDP proxy",
            },
            Self::ManualFirewall => SmartToolDescriptor {
                id: self,
                title: "Manual firewall overrides",
                subtitle: "Per-engine, per-carrier SNI, host, port, and resolver",
            },
            Self::Catalog => SmartToolDescriptor {
                id: self,
                title: "Engine catalog",
                subtitle: "Canonical 31-variant engine metadata for UI sync",
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartToolDescriptor {
    pub id: SmartTool,
    pub title: &'static str,
    pub subtitle: &'static str,
}

/// Owned snapshot of the catalog serialized by [`catalog_json`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogSnapshot {
    pub total_variants: usize,
    pub concrete_count: usize,
    pub visible_manual_count: usize,
    pub folded_count: usize,
    pub engines: Vec<CatalogEntry>,
    pub tools: Vec<SmartToolEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEntry {
    pub id: EngineId,
    pub number: u8,
    pub title: String,
    pub subtitle: String,
    pub category: EngineCategory,
    pub support_tier: SupportTier,
    pub core_group: String,
    pub is_slow_start: bool,
    pub default_included_in_auto: bool,
    pub smart_raceable: bool,
    pub timeout_ms: u64,
    pub folded_under: Option<EngineId>,
    pub firewall_engine: Option<FirewallEngine>,
    pub requires_input: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartToolEntry {
    pub id: SmartTool,
    pub title: String,
    pub subtitle: String,
}

/// Build an owned serializable snapshot of the canonical catalog.
pub fn catalog_snapshot() -> CatalogSnapshot {
    let engines = EngineId::ALL
        .into_iter()
        .map(|id| {
            let m = id.meta();
            CatalogEntry {
                id: m.id,
                number: m.number,
                title: m.title.to_string(),
                subtitle: m.subtitle.to_string(),
                category: m.category,
                support_tier: m.support_tier,
                core_group: m.core_group.to_string(),
                is_slow_start: m.is_slow_start,
                default_included_in_auto: m.default_included_in_auto,
                smart_raceable: m.smart_raceable,
                timeout_ms: m.timeout_ms,
                folded_under: m.folded_under,
                firewall_engine: m.firewall_engine,
                requires_input: m.requires_input,
            }
        })
        .collect();
    let tools = SmartTool::ALL
        .into_iter()
        .map(|t| {
            let d = t.descriptor();
            SmartToolEntry {
                id: d.id,
                title: d.title.to_string(),
                subtitle: d.subtitle.to_string(),
            }
        })
        .collect();
    CatalogSnapshot {
        total_variants: EngineId::ALL.len(),
        concrete_count: EngineId::CONCRETE.len(),
        visible_manual_count: EngineId::VISIBLE_MANUAL.len(),
        folded_count: EngineId::FOLDED.len(),
        engines,
        tools,
    }
}

/// Serialize the canonical catalog to JSON for desktop/mobile FFI sync.
pub fn catalog_json() -> String {
    serde_json::to_string_pretty(&catalog_snapshot()).expect("catalog serializes cleanly")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn exact_catalog_counts_and_uniqueness() {
        assert_eq!(EngineId::ALL.len(), 31);
        assert_eq!(EngineId::CONCRETE.len(), 30);
        assert_eq!(EngineId::VISIBLE_MANUAL.len(), 25);
        assert_eq!(EngineId::FOLDED.len(), 5);

        let mut ids = BTreeSet::new();
        let mut numbers = BTreeSet::new();
        for id in EngineId::ALL {
            let m = id.meta();
            assert!(ids.insert(id.as_str()));
            assert!(numbers.insert(m.number));
            assert_eq!(EngineId::parse(id.as_str()), Some(id));
        }
        for id in EngineId::CONCRETE {
            assert!(!id.is_auto());
            assert!((1..=30).contains(&id.meta().number));
        }
        for id in EngineId::FOLDED {
            assert!(id.meta().folded_under.is_some());
        }
        for id in EngineId::VISIBLE_MANUAL {
            assert!(id.meta().folded_under.is_none());
        }

        // All 11 FirewallEngine variants are mapped.
        let fw_mapped: BTreeSet<FirewallEngine> = EngineId::CONCRETE
            .into_iter()
            .filter_map(|id| id.meta().firewall_engine)
            .collect();
        assert_eq!(fw_mapped.len(), FirewallEngine::ALL.len());
    }

    #[test]
    fn chain_options_fold_onto_base_engines() {
        let mut chains = ChainOptions::default();
        assert_eq!(resolve_effective_engine(EngineId::Warp, &chains), EngineId::Warp);
        assert_eq!(resolve_effective_engine(EngineId::Lantern, &chains), EngineId::Lantern);

        chains.warp_psiphon = true;
        chains.direct_tor = true;
        chains.direct_psiphon = true;
        chains.direct_urnetwork = true;
        chains.unbounded = true;

        assert_eq!(resolve_effective_engine(EngineId::Warp, &chains), EngineId::WarpPsiphon);
        assert_eq!(resolve_effective_engine(EngineId::Tor, &chains), EngineId::DirectTor);
        assert_eq!(resolve_effective_engine(EngineId::Psiphon, &chains), EngineId::DirectPsiphon);
        assert_eq!(resolve_effective_engine(EngineId::Urnetwork, &chains), EngineId::DirectUrnetwork);
        assert_eq!(resolve_effective_engine(EngineId::Lantern, &chains), EngineId::Unbounded);
        assert_eq!(resolve_effective_engine(EngineId::Direct, &chains), EngineId::DirectTor);
    }

    #[test]
    fn catalog_json_round_trips() {
        let json = catalog_json();
        let parsed: CatalogSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.total_variants, 31);
        assert_eq!(parsed.concrete_count, 30);
        assert_eq!(parsed.visible_manual_count, 25);
        assert_eq!(parsed.folded_count, 5);
        assert_eq!(parsed.engines.len(), 31);
        assert_eq!(parsed.tools.len(), 5);
    }
}

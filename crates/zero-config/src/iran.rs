//! Iran-specific ISP presets, smart split-tunneling, and anti-sanction rules.
//!
//! Different Iranian ISPs run markedly different DPI profiles: mobile carriers
//! (MCI / Hamrah-e Aval, Irancell, Rightel) aggressively throttle or drop raw
//! UDP/QUIC and fingerprint standard WireGuard/TLS handshakes, whereas fixed
//! ISPs (TCI / Mokhaberat, Shatel, Asiatech) behave differently on fragment
//! sizes and IPv6 lanes. Keeping these profiles in `zero-config` lets desktop,
//! mobile, and headless clients share one deterministic tuning table.

use crate::presets::{Enabled, RuleAction, UserRule};

/// Major Iranian ISP/network environments plus a strict blackout preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum IranIsp {
    #[default]
    Auto,
    Mci,
    Irancell,
    Rightel,
    Tci,
    Shatel,
    Asiatech,
    Blackout,
}

impl IranIsp {
    pub const ALL: [IranIsp; 8] = [
        IranIsp::Auto,
        IranIsp::Mci,
        IranIsp::Irancell,
        IranIsp::Rightel,
        IranIsp::Tci,
        IranIsp::Shatel,
        IranIsp::Asiatech,
        IranIsp::Blackout,
    ];

    pub fn key(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Mci => "mci",
            Self::Irancell => "irancell",
            Self::Rightel => "rightel",
            Self::Tci => "tci",
            Self::Shatel => "shatel",
            Self::Asiatech => "asiatech",
            Self::Blackout => "blackout",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "Auto (Balanced Iran)",
            Self::Mci => "MCI (Hamrah-e Aval)",
            Self::Irancell => "Irancell (MTN)",
            Self::Rightel => "Rightel",
            Self::Tci => "TCI (Mokhaberat)",
            Self::Shatel => "Shatel",
            Self::Asiatech => "Asiatech",
            Self::Blackout => "NIN Blackout (Whitelist)",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value.trim().to_ascii_lowercase().as_str() {
            "auto" | "" => Self::Auto,
            "mci" | "hamrah" | "hamrah-e-aval" => Self::Mci,
            "irancell" | "mtn" => Self::Irancell,
            "rightel" => Self::Rightel,
            "tci" | "mokhaberat" => Self::Tci,
            "shatel" => Self::Shatel,
            "asiatech" => Self::Asiatech,
            "blackout" | "nin" | "emergency" => Self::Blackout,
            _ => return None,
        })
    }

    /// Return the tuned transport, fragment, IPv6, and AmneziaWG 2.0 CPS
    /// parameters for this network.
    pub fn profile(self) -> IspProfile {
        match self {
            Self::Auto => IspProfile {
                isp: self,
                fragment_enabled: true,
                fragment_size: 20,
                jitter_delay_ms: 15,
                prefer_ipv6: false,
                allow_udp_quic: true,
                utls_fingerprint: "chrome",
                cps_i1: "<b 0xc00000000108><r 16><t><r 24>",
                transport_priority: &["reality", "xhttp", "tide", "webtunnel", "naive", "ws"],
                notes: "Balanced TLS fragmentation with REALITY/XHTTP/Tide priority.",
            },
            Self::Mci => IspProfile {
                isp: self,
                fragment_enabled: true,
                fragment_size: 12,
                jitter_delay_ms: 18,
                prefer_ipv6: true,
                allow_udp_quic: false,
                utls_fingerprint: "chrome",
                // QUIC-like Initial CPS packet to slip past MCI UDP whitelists.
                cps_i1: "<b 0xc30000000108><r 8><b 0x08><r 8><b 0x004075><r 32>",
                transport_priority: &["xhttp", "tide", "webtunnel", "reality", "naive", "ws"],
                notes: "Tight 12 B ClientHello split, IPv6-first, TCP/HTTP2 preferred over raw UDP.",
            },
            Self::Irancell => IspProfile {
                isp: self,
                fragment_enabled: true,
                fragment_size: 16,
                jitter_delay_ms: 14,
                prefer_ipv6: true,
                allow_udp_quic: true,
                utls_fingerprint: "ios",
                // DNS-query-shaped CPS packet for Irancell mobile gateways.
                cps_i1: "<r 2><b 0x010000010000000000000377777706676f6f676c6503636f6d0000010001>",
                transport_priority: &["reality", "xhttp", "webtunnel", "tide", "hysteria2", "ws"],
                notes: "16 B fragment, IPv6-preferred, DNS-shaped AWG CPS + REALITY/XHTTP.",
            },
            Self::Rightel => IspProfile {
                isp: self,
                fragment_enabled: true,
                fragment_size: 14,
                jitter_delay_ms: 16,
                prefer_ipv6: false,
                allow_udp_quic: false,
                utls_fingerprint: "chrome",
                cps_i1: "<b 0xc00000000108><r 12><c><r 20>",
                transport_priority: &["xhttp", "webtunnel", "tide", "reality", "ws"],
                notes: "Aggressive TCP/HTTPS mimicry for Rightel mobile gateways.",
            },
            Self::Tci => IspProfile {
                isp: self,
                fragment_enabled: true,
                fragment_size: 24,
                jitter_delay_ms: 12,
                prefer_ipv6: false,
                allow_udp_quic: true,
                utls_fingerprint: "firefox",
                cps_i1: "<b 0xc30000000108><r 16><t><r 20>",
                transport_priority: &["reality", "xhttp", "naive", "tide", "tuic", "ws"],
                notes: "24 B fragment tuned for TCI/Mokhaberat ADSL/FTTH DPI.",
            },
            Self::Shatel => IspProfile {
                isp: self,
                fragment_enabled: true,
                fragment_size: 28,
                jitter_delay_ms: 10,
                prefer_ipv6: true,
                allow_udp_quic: true,
                utls_fingerprint: "chrome",
                cps_i1: "<b 0xc00000000108><r 16><r 24>",
                transport_priority: &["reality", "xhttp", "hysteria2", "naive", "tide"],
                notes: "Fast path with REALITY/XHTTP/Hysteria2 and IPv6 enabled.",
            },
            Self::Asiatech => IspProfile {
                isp: self,
                fragment_enabled: true,
                fragment_size: 20,
                jitter_delay_ms: 12,
                prefer_ipv6: false,
                allow_udp_quic: true,
                utls_fingerprint: "chrome",
                cps_i1: "<r 2><b 0x01000001000000000000037777770661706172617403636f6d0000010001>",
                transport_priority: &["reality", "xhttp", "webtunnel", "tide", "ws"],
                notes: "20 B fragment with REALITY, XHTTP, and WebTunnel fallback.",
            },
            Self::Blackout => IspProfile {
                isp: self,
                fragment_enabled: true,
                fragment_size: 8,
                jitter_delay_ms: 25,
                prefer_ipv6: true,
                allow_udp_quic: false,
                utls_fingerprint: "chrome",
                cps_i1: "<r 2><b 0x010000010000000000000377777706676f6f676c6503636f6d0000010001>",
                transport_priority: &["masterdns", "dnstt", "webtunnel", "tide", "tor"],
                notes: "Strict whitelist survival: DNS tunnels, WebTunnel, Tide, and Tor bridges.",
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IspProfile {
    pub isp: IranIsp,
    pub fragment_enabled: bool,
    pub fragment_size: u16,
    pub jitter_delay_ms: u64,
    pub prefer_ipv6: bool,
    pub allow_udp_quic: bool,
    pub utls_fingerprint: &'static str,
    pub cps_i1: &'static str,
    pub transport_priority: &'static [&'static str],
    pub notes: &'static str,
}

/// Smart Iran split-tunneling rules: bypass `.ir`, banking/Shaparak, essential
/// domestic apps, and private LAN subnets so users never have to turn off
/// ZeroNet for banking, rideshare, or local devices.
pub fn iran_direct_rules() -> Vec<UserRule> {
    vec![
        UserRule {
            action: RuleAction::Direct,
            domain: vec![
                "ir".into(),
                "shaparak.ir".into(),
                "snapp.ir".into(),
                "snappfood.ir".into(),
                "digikala.com".into(),
                "divar.ir".into(),
                "aparat.com".into(),
                "tapsi.ir".into(),
                "torob.com".into(),
                "cafebazaar.ir".into(),
                "myket.ir".into(),
                "neshan.org".into(),
                "balad.ir".into(),
                "rubika.ir".into(),
                "eitaa.com".into(),
                "bale.ai".into(),
                "splus.ir".into(),
                "bmi.ir".into(),
                "bankmellat.ir".into(),
                "tejaratbank.ir".into(),
                "sb24.ir".into(),
                "blubank.com".into(),
            ],
            ip: vec![],
            process: vec![],
            port: String::new(),
            network: String::new(),
            enabled: Enabled(true),
        },
        UserRule {
            action: RuleAction::Direct,
            domain: vec![],
            ip: vec![
                "10.0.0.0/8".into(),
                "127.0.0.0/8".into(),
                "172.16.0.0/12".into(),
                "192.168.0.0/16".into(),
                "169.254.0.0/16".into(),
                "::1/128".into(),
                "fc00::/7".into(),
                "fe80::/10".into(),
            ],
            process: vec![],
            port: String::new(),
            network: String::new(),
            enabled: Enabled(true),
        },
    ]
}

/// Anti-Sanction Only rules: tunnel developer, gaming, and geo-restricted
/// endpoints while keeping general traffic direct at native line speed.
pub fn anti_sanction_only_rules() -> Vec<UserRule> {
    vec![
        UserRule {
            action: RuleAction::Proxy,
            domain: vec![
                "docker.io".into(),
                "docker.com".into(),
                "gcr.io".into(),
                "ghcr.io".into(),
                "registry.npmjs.org".into(),
                "crates.io".into(),
                "pypi.org".into(),
                "files.pythonhosted.org".into(),
                "dl.google.com".into(),
                "android.com".into(),
                "developer.android.com".into(),
                "googleapis.com".into(),
                "openai.com".into(),
                "anthropic.com".into(),
                "claude.ai".into(),
                "gemini.google.com".into(),
                "nvidia.com".into(),
                "amd.com".into(),
                "oracle.com".into(),
                "jetbrains.com".into(),
                "steampowered.com".into(),
                "epicgames.com".into(),
                "ea.com".into(),
                "riotgames.com".into(),
                "playstation.net".into(),
                "xboxlive.com".into(),
            ],
            ip: vec![],
            process: vec![],
            port: String::new(),
            network: String::new(),
            enabled: Enabled(true),
        },
        UserRule {
            action: RuleAction::Direct,
            domain: vec!["ir".into()],
            ip: vec![
                "10.0.0.0/8".into(),
                "172.16.0.0/12".into(),
                "192.168.0.0/16".into(),
            ],
            process: vec![],
            port: String::new(),
            network: String::new(),
            enabled: Enabled(true),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_iran_isp_round_trips_and_has_valid_profile() {
        for isp in IranIsp::ALL {
            assert_eq!(IranIsp::parse(isp.key()), Some(isp));
            let p = isp.profile();
            assert_eq!(p.isp, isp);
            assert!(p.fragment_size >= 8);
            assert!(!p.cps_i1.is_empty());
            assert!(!p.transport_priority.is_empty());
        }
        assert_eq!(IranIsp::parse("hamrah-e-aval"), Some(IranIsp::Mci));
        assert_eq!(IranIsp::parse("mokhaberat"), Some(IranIsp::Tci));
        assert_eq!(IranIsp::parse("nin"), Some(IranIsp::Blackout));
    }

    #[test]
    fn iran_split_and_anti_sanction_rules_are_non_empty() {
        let direct = iran_direct_rules();
        assert_eq!(direct.len(), 2);
        assert!(direct[0].domain.iter().any(|d| d == "shaparak.ir"));
        assert!(direct[1].ip.iter().any(|ip| ip == "192.168.0.0/16"));

        let anti = anti_sanction_only_rules();
        assert_eq!(anti.len(), 2);
        assert_eq!(anti[0].action, RuleAction::Proxy);
        assert!(anti[0].domain.iter().any(|d| d == "docker.io"));
    }
}

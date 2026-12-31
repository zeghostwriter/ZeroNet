//! Per-engine manual firewall overrides (SNI / front domain, fixed endpoint,
//! and DNS-tunnel resolver) with strict input normalization and validation.
//!
//! Matches the 11 configurable firewall engines and carrier presets so mobile,
//! desktop, and headless clients share one deterministic override schema.
//! An empty override always leaves the engine's built-in defaults untouched.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

/// Engines that accept manual firewall overrides at connect time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FirewallEngine {
    #[serde(rename = "masque")]
    Masque,
    #[serde(rename = "direct")]
    Direct,
    #[serde(rename = "v2")]
    V2,
    #[serde(rename = "donated_quic")]
    Quic,
    #[serde(rename = "lantern")]
    Lantern,
    #[serde(rename = "sstp")]
    Sstp,
    #[serde(rename = "opera")]
    Opera,
    #[serde(rename = "cloudflare")]
    Cloudflare,
    #[serde(rename = "tor_webtunnel")]
    Tor,
    #[serde(rename = "tor_snowflake")]
    Snowflake,
    #[serde(rename = "dnstt")]
    Dnstt,
}

impl FirewallEngine {
    pub const ALL: [FirewallEngine; 11] = [
        Self::Masque,
        Self::Direct,
        Self::V2,
        Self::Quic,
        Self::Lantern,
        Self::Sstp,
        Self::Opera,
        Self::Cloudflare,
        Self::Tor,
        Self::Snowflake,
        Self::Dnstt,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Self::Masque => "masque",
            Self::Direct => "direct",
            Self::V2 => "v2",
            Self::Quic => "donated_quic",
            Self::Lantern => "lantern",
            Self::Sstp => "sstp",
            Self::Opera => "opera",
            Self::Cloudflare => "cloudflare",
            Self::Tor => "tor_webtunnel",
            Self::Snowflake => "tor_snowflake",
            Self::Dnstt => "dnstt",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Masque => "WARP MASQUE",
            Self::Direct => "DIRECT",
            Self::V2 => "V2",
            Self::Quic => "Hysteria2/TUIC",
            Self::Lantern => "Lantern",
            Self::Sstp => "SSTP",
            Self::Opera => "Opera Proxy",
            Self::Cloudflare => "Cloudflare",
            Self::Tor => "Tor WebTunnel",
            Self::Snowflake => "Snowflake",
            Self::Dnstt => "DNS tunnel",
        }
    }

    pub fn pref_key(self) -> String {
        format!("fw_{}", self.id())
    }

    /// Whether a TLS SNI / front domain override applies to this engine.
    pub fn supports_sni(self) -> bool {
        !matches!(self, Self::Dnstt)
    }

    /// Whether a fixed server host/port override applies to this engine.
    pub fn supports_endpoint(self) -> bool {
        !matches!(self, Self::Direct | Self::Tor | Self::Snowflake)
    }

    /// Whether a DNS-tunnel resolver override applies to this engine.
    pub fn supports_resolver(self) -> bool {
        matches!(self, Self::Dnstt)
    }

    /// Default port when `host` is set without `port`, or `None` to keep the
    /// underlying profile's own port.
    pub fn default_port(self) -> Option<u16> {
        match self {
            Self::Masque | Self::Opera => Some(443),
            _ => None,
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Some(match raw.trim().to_ascii_lowercase().as_str() {
            "masque" => Self::Masque,
            "direct" => Self::Direct,
            "v2" => Self::V2,
            "donated_quic" | "quic" => Self::Quic,
            "lantern" => Self::Lantern,
            "sstp" => Self::Sstp,
            "opera" => Self::Opera,
            "cloudflare" => Self::Cloudflare,
            "tor_webtunnel" | "tor" => Self::Tor,
            "tor_snowflake" | "snowflake" => Self::Snowflake,
            "dnstt" => Self::Dnstt,
            _ => return None,
        })
    }
}

/// Carrier selector for per-operator firewall overrides.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum CarrierPreset {
    #[default]
    Auto,
    Mci,
    Irancell,
    Rightel,
    Other,
}

impl CarrierPreset {
    pub const ALL: [CarrierPreset; 5] = [
        Self::Auto,
        Self::Mci,
        Self::Irancell,
        Self::Rightel,
        Self::Other,
    ];

    pub fn id(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Mci => "mci",
            Self::Irancell => "irancell",
            Self::Rightel => "rightel",
            Self::Other => "other",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Some(match raw.trim().to_ascii_lowercase().as_str() {
            "auto" | "" => Self::Auto,
            "mci" | "hamrah" | "hamrah-e-aval" => Self::Mci,
            "irancell" | "mtn" => Self::Irancell,
            "rightel" => Self::Rightel,
            "other" => Self::Other,
            _ => return None,
        })
    }

    /// Map an Iranian MCC-MNC (`432-11` MCI, `432-35` Irancell, `432-20`
    /// Rightel, other `432-*` -> `Other`). Returns `None` for missing or
    /// non-Iranian codes.
    pub fn from_mcc_mnc(raw: &str) -> Option<Self> {
        let digits: String = raw.chars().filter(char::is_ascii_digit).collect();
        if !(5..=6).contains(&digits.len()) || !digits.starts_with("432") {
            return None;
        }
        let mnc: u32 = digits[3..].parse().ok()?;
        Some(match mnc {
            11 => Self::Mci,
            35 => Self::Irancell,
            20 => Self::Rightel,
            _ => Self::Other,
        })
    }
}

/// Validation failure returned by [`FirewallOverride`] and [`ManualFirewallConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirewallError {
    InvalidSni(String),
    InvalidHost(String),
    HostHasPort(String),
    InvalidPort(u16),
    PortWithoutHost,
    InvalidResolver(String),
    UnsupportedField {
        engine: FirewallEngine,
        field: &'static str,
    },
}

impl fmt::Display for FirewallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSni(v) => write!(f, "invalid firewall SNI domain: {v:?}"),
            Self::InvalidHost(v) => write!(f, "invalid firewall host: {v:?}"),
            Self::HostHasPort(v) => {
                write!(f, "host must not include a port (use `port` field): {v:?}")
            }
            Self::InvalidPort(p) => write!(f, "port must be in 1..=65535, got {p}"),
            Self::PortWithoutHost => write!(f, "port cannot be set without host"),
            Self::InvalidResolver(v) => write!(f, "invalid dnstt resolver: {v:?}"),
            Self::UnsupportedField { engine, field } => {
                write!(f, "engine {} does not support field `{field}`", engine.id())
            }
        }
    }
}

impl std::error::Error for FirewallError {}

/// Manual override fields for one `(FirewallEngine, CarrierPreset)` pair.
///
/// Leaving every field `None` (or empty) means "use engine default".
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FirewallOverride {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolver: Option<String>,
}

impl FirewallOverride {
    /// True when no override value is populated.
    pub fn is_empty(&self) -> bool {
        let blank = |v: &Option<String>| v.as_deref().is_none_or(|s| s.trim().is_empty());
        blank(&self.sni) && blank(&self.host) && self.port.is_none() && blank(&self.resolver)
    }

    /// Normalize and validate all fields without engine-specific capability checks.
    pub fn validate(&self) -> Result<Self, FirewallError> {
        let sni = match self.sni.as_deref() {
            Some(raw) if !raw.trim().is_empty() => Some(normalize_sni(raw)?),
            _ => None,
        };
        let host = match self.host.as_deref() {
            Some(raw) if !raw.trim().is_empty() => Some(normalize_host(raw)?),
            _ => None,
        };
        let port = match self.port {
            Some(0) => return Err(FirewallError::InvalidPort(0)),
            Some(p) => {
                if host.is_none() {
                    return Err(FirewallError::PortWithoutHost);
                }
                Some(p)
            }
            None => None,
        };
        let resolver = match self.resolver.as_deref() {
            Some(raw) if !raw.trim().is_empty() => Some(normalize_resolver(raw)?),
            _ => None,
        };
        Ok(Self {
            sni,
            host,
            port,
            resolver,
        })
    }

    /// Normalize and validate all fields including engine capability checks.
    pub fn validate_for(&self, engine: FirewallEngine) -> Result<Self, FirewallError> {
        let clean = self.validate()?;
        if clean.sni.is_some() && !engine.supports_sni() {
            return Err(FirewallError::UnsupportedField {
                engine,
                field: "sni",
            });
        }
        if clean.host.is_some() && !engine.supports_endpoint() {
            return Err(FirewallError::UnsupportedField {
                engine,
                field: "host",
            });
        }
        if clean.port.is_some() && !engine.supports_endpoint() {
            return Err(FirewallError::UnsupportedField {
                engine,
                field: "port",
            });
        }
        if clean.resolver.is_some() && !engine.supports_resolver() {
            return Err(FirewallError::UnsupportedField {
                engine,
                field: "resolver",
            });
        }
        Ok(clean)
    }
}

/// Effective override resolved for one engine and carrier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallApplied {
    pub engine: FirewallEngine,
    pub carrier: CarrierPreset,
    pub sni: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub resolver: Option<String>,
}

impl FirewallApplied {
    /// Format `host:port` (bracketed for IPv6), using `fallback_port` when `port`
    /// is unset. Returns `None` when no `host` is set.
    pub fn host_port(&self, fallback_port: u16) -> Option<String> {
        let host = self.host.as_deref()?;
        let port = self.port.or(self.engine.default_port()).unwrap_or(fallback_port);
        Some(format!("{host}:{port}"))
    }

    /// Privacy-safe log line: names engine, carrier, and SNI domain, never raw
    /// custom server or resolver addresses.
    pub fn log_line(&self) -> String {
        let mut line = format!("[FW] {}: ", self.engine.label());
        match &self.sni {
            Some(sni) => line.push_str(&format!("firewall domain {sni} ({})", self.carrier.id())),
            None => line.push_str("firewall domain default"),
        }
        if self.host.is_some() {
            line.push_str(", custom server address");
        }
        if self.resolver.is_some() {
            line.push_str(", custom resolver");
        }
        line
    }
}

/// JSON-serializable map of per-engine × per-carrier manual firewall overrides.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManualFirewallConfig {
    #[serde(default)]
    pub entries: BTreeMap<FirewallEngine, BTreeMap<CarrierPreset, FirewallOverride>>,
}

impl ManualFirewallConfig {
    pub fn new() -> Self {
        Self::default()
    }

    /// True when no engine/carrier has a non-empty override.
    pub fn is_empty(&self) -> bool {
        self.entries
            .values()
            .all(|carriers| carriers.values().all(FirewallOverride::is_empty))
    }

    pub fn get(&self, engine: FirewallEngine, carrier: CarrierPreset) -> Option<&FirewallOverride> {
        self.entries.get(&engine)?.get(&carrier)
    }

    /// Insert or replace an override after strict validation. An empty override
    /// removes the entry and prunes empty engine maps.
    pub fn set(
        &mut self,
        engine: FirewallEngine,
        carrier: CarrierPreset,
        value: FirewallOverride,
    ) -> Result<(), FirewallError> {
        if value.is_empty() {
            self.remove(engine, carrier);
            return Ok(());
        }
        let validated = value.validate_for(engine)?;
        self.entries
            .entry(engine)
            .or_default()
            .insert(carrier, validated);
        Ok(())
    }

    pub fn remove(&mut self, engine: FirewallEngine, carrier: CarrierPreset) {
        if let Some(carriers) = self.entries.get_mut(&engine) {
            carriers.remove(&carrier);
            if carriers.is_empty() {
                self.entries.remove(&engine);
            }
        }
    }

    pub fn clear_engine(&mut self, engine: FirewallEngine) {
        self.entries.remove(&engine);
    }

    /// Resolve the effective override for `(engine, carrier)`.
    ///
    /// Lookup order per field: exact `carrier`, then `CarrierPreset::Auto`,
    /// then `CarrierPreset::Other`. Returns `None` if nothing applies.
    pub fn resolve(&self, engine: FirewallEngine, carrier: CarrierPreset) -> Option<FirewallApplied> {
        let carriers = self.entries.get(&engine)?;
        let candidates = match carrier {
            CarrierPreset::Auto => [CarrierPreset::Auto, CarrierPreset::Other, CarrierPreset::Auto],
            CarrierPreset::Other => [CarrierPreset::Other, CarrierPreset::Auto, CarrierPreset::Other],
            specific => [specific, CarrierPreset::Auto, CarrierPreset::Other],
        };
        let pick_sni = || {
            if !engine.supports_sni() {
                return None;
            }
            candidates
                .iter()
                .find_map(|c| carriers.get(c).and_then(|o| o.sni.clone()))
        };
        let pick_endpoint = || {
            if !engine.supports_endpoint() {
                return (None, None);
            }
            for c in &candidates {
                if let Some(o) = carriers.get(c) {
                    if o.host.is_some() {
                        return (o.host.clone(), o.port);
                    }
                }
            }
            (None, None)
        };
        let pick_resolver = || {
            if !engine.supports_resolver() {
                return None;
            }
            candidates
                .iter()
                .find_map(|c| carriers.get(c).and_then(|o| o.resolver.clone()))
        };

        let sni = pick_sni();
        let (host, port) = pick_endpoint();
        let resolver = pick_resolver();
        if sni.is_none() && host.is_none() && resolver.is_none() {
            return None;
        }
        Some(FirewallApplied {
            engine,
            carrier,
            sni,
            host,
            port,
            resolver,
        })
    }

    /// Strictly validate every stored entry against its engine's capabilities.
    pub fn validate(&self) -> Result<(), FirewallError> {
        for (&engine, carriers) in &self.entries {
            for ov in carriers.values() {
                if !ov.is_empty() {
                    ov.validate_for(engine)?;
                }
            }
        }
        Ok(())
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    pub fn from_json(json: &str) -> Result<Self, String> {
        let parsed: Self = serde_json::from_str(json).map_err(|e| e.to_string())?;
        parsed.validate().map_err(|e| e.to_string())?;
        Ok(parsed)
    }
}

/// Strip leading `http://` / `https://` schemes and trailing slashes, lowercased.
fn strip_scheme(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("https://") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = rest.to_string();
    }
    while s.ends_with('/') {
        s.pop();
    }
    s
}

/// Strict RFC-style FQDN hostname check (no IP literals, no ports, no paths).
pub fn is_valid_hostname(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    if s.starts_with('.') || s.ends_with('.') || !s.contains('.') {
        return false;
    }
    if s.parse::<Ipv4Addr>().is_ok() {
        return false;
    }
    let labels: Vec<&str> = s.split('.').collect();
    if let Some(tld) = labels.last() {
        if tld.len() < 2 || tld.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn looks_like_host_with_port(s: &str) -> bool {
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((ip, tail)) = rest.split_once("]:") {
            return ip.parse::<Ipv6Addr>().is_ok()
                && !tail.is_empty()
                && tail.bytes().all(|b| b.is_ascii_digit());
        }
        return false;
    }
    if s.matches(':').count() == 1 {
        if let Some((host, port)) = s.split_once(':') {
            return !port.is_empty()
                && port.bytes().all(|b| b.is_ascii_digit())
                && (host.parse::<Ipv4Addr>().is_ok() || is_valid_hostname(host));
        }
    }
    false
}

/// Validate and normalize a TLS SNI / front domain (hostname only; rejects IPs).
pub fn normalize_sni(raw: &str) -> Result<String, FirewallError> {
    let cleaned = strip_scheme(raw);
    if cleaned.is_empty() {
        return Err(FirewallError::InvalidSni(raw.to_string()));
    }
    if looks_like_host_with_port(&cleaned) {
        return Err(FirewallError::HostHasPort(cleaned));
    }
    if is_valid_hostname(&cleaned) {
        Ok(cleaned)
    } else {
        Err(FirewallError::InvalidSni(raw.to_string()))
    }
}

/// Validate and normalize a server host: hostname, IPv4, or bracketed IPv6.
/// Rejects schemes with leftover paths, bare IPv6, and embedded ports.
pub fn normalize_host(raw: &str) -> Result<String, FirewallError> {
    let cleaned = strip_scheme(raw);
    if cleaned.is_empty() {
        return Err(FirewallError::InvalidHost(raw.to_string()));
    }
    if looks_like_host_with_port(&cleaned) {
        return Err(FirewallError::HostHasPort(cleaned));
    }
    if let Some(inner) = cleaned.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let addr: Ipv6Addr = inner
            .parse()
            .map_err(|_| FirewallError::InvalidHost(raw.to_string()))?;
        return Ok(format!("[{addr}]"));
    }
    if let Ok(v4) = cleaned.parse::<Ipv4Addr>() {
        return Ok(v4.to_string());
    }
    if is_valid_hostname(&cleaned) {
        return Ok(cleaned);
    }
    Err(FirewallError::InvalidHost(raw.to_string()))
}

fn validate_addr_optional_port(authority: &str, raw: &str) -> Result<String, FirewallError> {
    if authority.is_empty() {
        return Err(FirewallError::InvalidResolver(raw.to_string()));
    }
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((ip_str, after)) = rest.split_once(']') {
            let addr: Ipv6Addr = ip_str
                .parse()
                .map_err(|_| FirewallError::InvalidResolver(raw.to_string()))?;
            if after.is_empty() {
                return Ok(format!("[{addr}]"));
            }
            let port_str = after
                .strip_prefix(':')
                .ok_or_else(|| FirewallError::InvalidResolver(raw.to_string()))?;
            let port = parse_nonzero_port(port_str)
                .ok_or_else(|| FirewallError::InvalidResolver(raw.to_string()))?;
            return Ok(format!("[{addr}]:{port}"));
        }
        return Err(FirewallError::InvalidResolver(raw.to_string()));
    }
    if authority.matches(':').count() == 1 {
        let (host, port_str) = authority
            .split_once(':')
            .ok_or_else(|| FirewallError::InvalidResolver(raw.to_string()))?;
        let port = parse_nonzero_port(port_str)
            .ok_or_else(|| FirewallError::InvalidResolver(raw.to_string()))?;
        if let Ok(v4) = host.parse::<Ipv4Addr>() {
            return Ok(format!("{v4}:{port}"));
        }
        if is_valid_hostname(host) {
            return Ok(format!("{host}:{port}"));
        }
        return Err(FirewallError::InvalidResolver(raw.to_string()));
    }
    if let Ok(v4) = authority.parse::<Ipv4Addr>() {
        return Ok(v4.to_string());
    }
    if is_valid_hostname(authority) {
        return Ok(authority.to_string());
    }
    Err(FirewallError::InvalidResolver(raw.to_string()))
}

fn parse_nonzero_port(s: &str) -> Option<u16> {
    if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = s.parse().ok()?;
    (port >= 1).then_some(port)
}

/// Validate and normalize a `dnstt` resolver specification.
///
/// Accepted forms:
/// - `https://<host|ipv4|[ipv6]>[:port][/path]` (DoH)
/// - `dot:<host|ipv4|[ipv6]>[:port]` (DoT)
/// - `udp:<host|ipv4|[ipv6]>[:port]` (plain UDP DNS)
/// - `<host|ipv4|[ipv6]>[:port]` (normalized to `udp:<...>`)
pub fn normalize_resolver(raw: &str) -> Result<String, FirewallError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
        return Err(FirewallError::InvalidResolver(raw.to_string()));
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("https://") {
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &trimmed[8 + idx..]),
            None => (rest, "/dns-query"),
        };
        let norm_auth = validate_addr_optional_port(authority, raw)?;
        let clean_path = if path == "/" { "/dns-query" } else { path };
        return Ok(format!("https://{norm_auth}{clean_path}"));
    }
    if let Some(rest) = lower.strip_prefix("dot:") {
        let norm = validate_addr_optional_port(rest, raw)?;
        return Ok(format!("dot:{norm}"));
    }
    if let Some(rest) = lower.strip_prefix("udp:") {
        let norm = validate_addr_optional_port(rest, raw)?;
        return Ok(format!("udp:{norm}"));
    }
    if lower.contains("://") {
        return Err(FirewallError::InvalidResolver(raw.to_string()));
    }
    let norm = validate_addr_optional_port(&lower, raw)?;
    Ok(format!("udp:{norm}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eleven_engines_have_unique_ids_and_pref_keys() {
        assert_eq!(FirewallEngine::ALL.len(), 11);
        let mut ids = std::collections::BTreeSet::new();
        let mut keys = std::collections::BTreeSet::new();
        for engine in FirewallEngine::ALL {
            assert!(ids.insert(engine.id()));
            assert!(keys.insert(engine.pref_key()));
            assert_eq!(FirewallEngine::parse(engine.id()), Some(engine));
        }
        assert_eq!(FirewallEngine::parse(" DNSTT "), Some(FirewallEngine::Dnstt));
        assert_eq!(FirewallEngine::parse("psiphon"), None);
        assert_eq!(FirewallEngine::Masque.default_port(), Some(443));
        assert_eq!(FirewallEngine::Opera.default_port(), Some(443));
        assert_eq!(FirewallEngine::V2.default_port(), None);
    }

    #[test]
    fn carrier_mcc_mnc_classification() {
        assert_eq!(CarrierPreset::from_mcc_mnc("43211"), Some(CarrierPreset::Mci));
        assert_eq!(
            CarrierPreset::from_mcc_mnc("432-35"),
            Some(CarrierPreset::Irancell)
        );
        assert_eq!(
            CarrierPreset::from_mcc_mnc("432020"),
            Some(CarrierPreset::Rightel)
        );
        assert_eq!(
            CarrierPreset::from_mcc_mnc("43299"),
            Some(CarrierPreset::Other)
        );
        assert_eq!(CarrierPreset::from_mcc_mnc("310260"), None);
        assert_eq!(CarrierPreset::from_mcc_mnc(""), None);
    }

    #[test]
    fn empty_config_resolves_to_none_and_round_trips_json() {
        let cfg = ManualFirewallConfig::new();
        assert!(cfg.is_empty());
        for engine in FirewallEngine::ALL {
            for carrier in CarrierPreset::ALL {
                assert_eq!(cfg.resolve(engine, carrier), None);
            }
        }
        let json = cfg.to_json().unwrap();
        let decoded = ManualFirewallConfig::from_json(&json).unwrap();
        assert_eq!(decoded, cfg);
    }

    #[test]
    fn sni_strips_scheme_and_rejects_ips_and_ports() {
        assert_eq!(
            normalize_sni("  HTTPS://Front.Example.COM/  ").unwrap(),
            "front.example.com"
        );
        assert_eq!(
            normalize_sni("http://cdn.example.org").unwrap(),
            "cdn.example.org"
        );
        assert!(matches!(
            normalize_sni("192.0.2.1"),
            Err(FirewallError::InvalidSni(_))
        ));
        assert!(matches!(
            normalize_sni("front.example.com:443"),
            Err(FirewallError::HostHasPort(_))
        ));
        assert!(matches!(
            normalize_sni("https://front.example.com/path"),
            Err(FirewallError::InvalidSni(_))
        ));
        assert!(matches!(
            normalize_sni("localhost"),
            Err(FirewallError::InvalidSni(_))
        ));
    }

    #[test]
    fn host_accepts_hostname_ipv4_bracketed_ipv6_and_rejects_bad_forms() {
        assert_eq!(
            normalize_host("https://Edge.Example.com/").unwrap(),
            "edge.example.com"
        );
        assert_eq!(normalize_host("192.0.2.10").unwrap(), "192.0.2.10");
        assert_eq!(normalize_host("[2001:db8::1]").unwrap(), "[2001:db8::1]");
        // Bare IPv6 rejected: must be bracketed.
        assert!(matches!(
            normalize_host("2001:db8::1"),
            Err(FirewallError::InvalidHost(_))
        ));
        // Embedded ports rejected.
        assert!(matches!(
            normalize_host("192.0.2.10:443"),
            Err(FirewallError::HostHasPort(_))
        ));
        assert!(matches!(
            normalize_host("edge.example.com:8443"),
            Err(FirewallError::HostHasPort(_))
        ));
        assert!(matches!(
            normalize_host("[2001:db8::1]:443"),
            Err(FirewallError::HostHasPort(_))
        ));
        // Leading zeros in IPv4 rejected by std Ipv4Addr parser.
        assert!(matches!(
            normalize_host("01.2.3.4"),
            Err(FirewallError::InvalidHost(_))
        ));
    }

    #[test]
    fn port_validation_rules() {
        let ov_zero = FirewallOverride {
            host: Some("192.0.2.1".into()),
            port: Some(0),
            ..Default::default()
        };
        assert_eq!(ov_zero.validate(), Err(FirewallError::InvalidPort(0)));

        let ov_no_host = FirewallOverride {
            port: Some(443),
            ..Default::default()
        };
        assert_eq!(ov_no_host.validate(), Err(FirewallError::PortWithoutHost));

        let ov_ok = FirewallOverride {
            host: Some("[2001:db8::2]".into()),
            port: Some(8443),
            ..Default::default()
        };
        assert!(ov_ok.validate().is_ok());
    }

    #[test]
    fn resolver_validation_for_dnstt() {
        assert_eq!(
            normalize_resolver("https://1.1.1.1/dns-query").unwrap(),
            "https://1.1.1.1/dns-query"
        );
        assert_eq!(
            normalize_resolver("https://dns.example.com").unwrap(),
            "https://dns.example.com/dns-query"
        );
        assert_eq!(
            normalize_resolver("https://[2001:db8::53]:8443/q").unwrap(),
            "https://[2001:db8::53]:8443/q"
        );
        assert_eq!(
            normalize_resolver("dot:dns.example.com:853").unwrap(),
            "dot:dns.example.com:853"
        );
        assert_eq!(
            normalize_resolver("udp:192.0.2.53:53").unwrap(),
            "udp:192.0.2.53:53"
        );
        assert_eq!(
            normalize_resolver("192.0.2.53").unwrap(),
            "udp:192.0.2.53"
        );
        for bad in [
            "",
            "ftp://1.1.1.1",
            "http://1.1.1.1/dns-query",
            "udp:192.0.2.53:0",
            "dot:",
            "https://",
            "not a resolver",
        ] {
            assert!(
                matches!(
                    normalize_resolver(bad),
                    Err(FirewallError::InvalidResolver(_))
                ),
                "expected error for {bad:?}"
            );
        }
    }

    #[test]
    fn engine_capability_enforcement_and_carrier_fallback() {
        let mut cfg = ManualFirewallConfig::new();
        assert_eq!(
            cfg.set(
                FirewallEngine::Dnstt,
                CarrierPreset::Auto,
                FirewallOverride {
                    sni: Some("front.example.com".into()),
                    ..Default::default()
                },
            ),
            Err(FirewallError::UnsupportedField {
                engine: FirewallEngine::Dnstt,
                field: "sni",
            })
        );
        assert_eq!(
            cfg.set(
                FirewallEngine::Tor,
                CarrierPreset::Auto,
                FirewallOverride {
                    host: Some("192.0.2.1".into()),
                    ..Default::default()
                },
            ),
            Err(FirewallError::UnsupportedField {
                engine: FirewallEngine::Tor,
                field: "host",
            })
        );
        assert_eq!(
            cfg.set(
                FirewallEngine::V2,
                CarrierPreset::Auto,
                FirewallOverride {
                    resolver: Some("udp:1.1.1.1:53".into()),
                    ..Default::default()
                },
            ),
            Err(FirewallError::UnsupportedField {
                engine: FirewallEngine::V2,
                field: "resolver",
            })
        );

        cfg.set(
            FirewallEngine::V2,
            CarrierPreset::Other,
            FirewallOverride {
                sni: Some("default.example.com".into()),
                host: Some("[2001:db8::9]".into()),
                port: Some(8443),
                resolver: None,
            },
        )
        .unwrap();
        cfg.set(
            FirewallEngine::V2,
            CarrierPreset::Mci,
            FirewallOverride {
                sni: Some("mci.example.com".into()),
                ..Default::default()
            },
        )
        .unwrap();

        let mci = cfg.resolve(FirewallEngine::V2, CarrierPreset::Mci).unwrap();
        assert_eq!(mci.sni.as_deref(), Some("mci.example.com"));
        assert_eq!(mci.host_port(443).as_deref(), Some("[2001:db8::9]:8443"));
        assert!(!mci.log_line().contains("2001:db8::9"));

        let irancell = cfg
            .resolve(FirewallEngine::V2, CarrierPreset::Irancell)
            .unwrap();
        assert_eq!(irancell.sni.as_deref(), Some("default.example.com"));

        // Setting empty removes the entry and prunes empty engine map.
        cfg.set(
            FirewallEngine::V2,
            CarrierPreset::Mci,
            FirewallOverride::default(),
        )
        .unwrap();
        assert!(cfg.get(FirewallEngine::V2, CarrierPreset::Mci).is_none());

        let json = cfg.to_json().unwrap();
        assert_eq!(ManualFirewallConfig::from_json(&json).unwrap(), cfg);
        assert!(ManualFirewallConfig::from_json(
            r#"{"entries":{"v2":{"auto":{"port":443}}}}"#
        )
        .is_err());
    }
}

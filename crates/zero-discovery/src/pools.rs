//! Clean-room pool parsers, deduplicators, and rotators for public VPN/proxy sources.
//!
//! Covers Amnezia/WireGuard JSON pools, Shadowmere Outline `ss://` pools (with
//! 30-minute refresh TTL), VPN Gate `servers.csv` pools, Tor WebTunnel/Snowflake
//! bridge pools, and clean-IP edge pools with failure cooldowns.

use std::collections::HashSet;
use std::time::Duration;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Recommended refresh interval for public Outline/Shadowmere pools (30 minutes).
pub const OUTLINE_REFRESH_TTL: Duration = Duration::from_secs(30 * 60);
/// Default cooldown applied to a clean-IP edge after a connection failure (5 minutes).
pub const DEFAULT_EDGE_COOLDOWN_SECS: u64 = 5 * 60;

// ---------------------------------------------------------------------------
// Amnezia / WireGuard pool
// ---------------------------------------------------------------------------

/// One parsed entry from an Amnezia/WireGuard JSON pool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmneziaPoolEntry {
    pub name: Option<String>,
    pub endpoint: String,
    pub uri_or_config: String,
    pub protocol: String,
    pub country: Option<String>,
    pub is_amnezia_obfuscated: bool,
}

/// Parse an Amnezia/WireGuard JSON pool (bare array or `{entries|configs|servers|peers: [...]}`).
pub fn parse_amnezia_pool_json(raw: &str) -> Result<Vec<AmneziaPoolEntry>, String> {
    let root: Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid Amnezia pool JSON: {e}"))?;
    let items = if let Some(arr) = root.as_array() {
        arr.as_slice()
    } else if let Some(obj) = root.as_object() {
        ["entries", "configs", "servers", "peers", "data"]
            .iter()
            .find_map(|k| obj.get(*k).and_then(Value::as_array))
            .map(Vec::as_slice)
            .ok_or_else(|| "Amnezia pool JSON missing entry array".to_string())?
    } else {
        return Err("Amnezia pool JSON root must be an array or object".into());
    };

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in items {
        let entry = match item {
            Value::String(s) => build_amnezia_entry(None, None, None, s),
            Value::Object(map) => {
                let uri = ["uri", "config", "link", "vpn", "wg_config", "wireguard"]
                    .iter()
                    .find_map(|k| map.get(*k).and_then(Value::as_str));
                let Some(uri) = uri else {
                    continue;
                };
                let name = ["name", "label", "description", "remark"]
                    .iter()
                    .find_map(|k| map.get(*k).and_then(Value::as_str))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let endpoint = ["endpoint", "server", "host"]
                    .iter()
                    .find_map(|k| map.get(*k).and_then(Value::as_str));
                let country = ["country", "country_code", "countryCode"]
                    .iter()
                    .find_map(|k| map.get(*k).and_then(Value::as_str))
                    .map(|s| s.trim().to_ascii_uppercase())
                    .filter(|s| !s.is_empty());
                build_amnezia_entry(name, endpoint, country, uri)
            }
            _ => continue,
        };
        let Some(entry) = entry else {
            continue;
        };
        let dedup_key = entry
            .uri_or_config
            .split('#')
            .next()
            .unwrap_or(&entry.uri_or_config)
            .trim()
            .to_string();
        if seen.insert(dedup_key) {
            out.push(entry);
        }
    }
    Ok(out)
}

fn build_amnezia_entry(
    name: Option<String>,
    endpoint_hint: Option<&str>,
    country: Option<String>,
    raw_uri: &str,
) -> Option<AmneziaPoolEntry> {
    let trimmed = raw_uri.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let is_amnezia_scheme = lower.starts_with("amnezia://") || lower.starts_with("vpn://");
    let is_wg_scheme = lower.starts_with("wireguard://") || lower.starts_with("wg://");
    let is_wg_conf = lower.contains("[interface]") && lower.contains("[peer]");
    if !is_amnezia_scheme && !is_wg_scheme && !is_wg_conf {
        return None;
    }

    let is_amnezia_obfuscated = is_amnezia_scheme
        || ["jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4"]
            .iter()
            .any(|k| {
                lower.contains(&format!("{k}="))
                    || lower.contains(&format!("{k} ="))
                    || lower.contains(&format!("\"{k}\":"))
            });

    let endpoint = endpoint_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| extract_endpoint(trimmed))
        .unwrap_or_default();

    let protocol = if is_amnezia_scheme {
        trimmed.split("://").next().unwrap_or("amnezia").to_ascii_lowercase()
    } else if is_amnezia_obfuscated {
        "amneziawg".to_string()
    } else {
        "wireguard".to_string()
    };

    Some(AmneziaPoolEntry {
        name,
        endpoint,
        uri_or_config: trimmed.to_string(),
        protocol,
        country,
        is_amnezia_obfuscated,
    })
}

fn extract_endpoint(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim().eq_ignore_ascii_case("endpoint") {
                let ep = v.trim();
                if !ep.is_empty() {
                    return Some(ep.to_string());
                }
            }
        }
    }
    if let Some(after) = raw.split_once("://").map(|(_, rest)| rest) {
        let auth = after.split(&['/', '?', '#'][..]).next().unwrap_or(after);
        let host_port = auth.rsplit_once('@').map(|(_, hp)| hp).unwrap_or(auth);
        if host_port.contains(':') && !host_port.is_empty() {
            return Some(host_port.to_string());
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Outline / Shadowmere pool
// ---------------------------------------------------------------------------

/// One Shadowsocks entry parsed from a Shadowmere-style JSON feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutlinePoolEntry {
    pub id: Option<String>,
    pub ss_url: String,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub method: Option<String>,
    pub country_code: Option<String>,
    pub is_active: bool,
    pub fetched_at_secs: Option<u64>,
}

/// Parse Shadowmere JSON (`{"results":[...]}` or bare array `[...]`) into deduplicated entries.
pub fn parse_shadowmere_json(
    raw: &str,
    fetched_at_secs: Option<u64>,
) -> Result<Vec<OutlinePoolEntry>, String> {
    let root: Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid Shadowmere JSON: {e}"))?;
    let items = if let Some(arr) = root.as_array() {
        arr.as_slice()
    } else if let Some(obj) = root.as_object() {
        ["results", "servers", "keys", "data"]
            .iter()
            .find_map(|k| obj.get(*k).and_then(Value::as_array))
            .map(Vec::as_slice)
            .ok_or_else(|| "Shadowmere JSON missing results array".to_string())?
    } else {
        return Err("Shadowmere JSON root must be an array or object".into());
    };

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(ss_url) = ["access_url", "ss_url", "url", "link"]
            .iter()
            .find_map(|k| obj.get(*k).and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| s.to_ascii_lowercase().starts_with("ss://"))
        else {
            continue;
        };
        let key = ss_url.split('#').next().unwrap_or(ss_url).to_string();
        if !seen.insert(key) {
            continue;
        }
        let id = obj.get("id").and_then(|v| match v {
            Value::String(s) => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        });
        let (parsed_method, parsed_host, parsed_port) = parse_ss_summary(ss_url);
        let method = ["method", "cipher"]
            .iter()
            .find_map(|k| obj.get(*k).and_then(Value::as_str))
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .or(parsed_method);
        let host = obj
            .get("host")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or(parsed_host);
        let port = obj
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .or(parsed_port);
        let country_code = ["location_country_code", "country_code", "countryCode", "country"]
            .iter()
            .find_map(|k| obj.get(*k).and_then(Value::as_str))
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty());
        let is_active = obj
            .get("is_active")
            .and_then(Value::as_bool)
            .unwrap_or(true);

        out.push(OutlinePoolEntry {
            id,
            ss_url: ss_url.to_string(),
            host,
            port,
            method,
            country_code,
            is_active,
            fetched_at_secs,
        });
    }
    Ok(out)
}

/// Filter an Outline pool by country code, cipher method, and active status.
pub fn filter_outline_pool(
    entries: &[OutlinePoolEntry],
    country: Option<&str>,
    method: Option<&str>,
    only_active: bool,
) -> Vec<OutlinePoolEntry> {
    let want_country = country.map(|c| c.trim().to_ascii_uppercase());
    let want_method = method.map(|m| m.trim().to_ascii_lowercase());
    entries
        .iter()
        .filter(|e| {
            if only_active && !e.is_active {
                return false;
            }
            if let Some(cc) = &want_country {
                if e.country_code.as_deref() != Some(cc.as_str()) {
                    return false;
                }
            }
            if let Some(m) = &want_method {
                if e.method.as_deref() != Some(m.as_str()) {
                    return false;
                }
            }
            true
        })
        .cloned()
        .collect()
}

/// Return `true` when an Outline pool snapshot is older than [`OUTLINE_REFRESH_TTL`] (30 min).
pub fn is_outline_pool_stale(fetched_at_secs: u64, now_secs: u64) -> bool {
    now_secs.saturating_sub(fetched_at_secs) >= OUTLINE_REFRESH_TTL.as_secs()
}

fn parse_ss_summary(ss_url: &str) -> (Option<String>, Option<String>, Option<u16>) {
    let body = ss_url
        .get(5..)
        .unwrap_or("")
        .split('#')
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("");
    let (userinfo, hostport) = if let Some((u, hp)) = body.split_once('@') {
        (Some(u), Some(hp))
    } else {
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(body.trim_end_matches('='))
            .or_else(|_| {
                base64::engine::general_purpose::STANDARD_NO_PAD
                    .decode(body.trim_end_matches('='))
            })
            .ok()
            .and_then(|b| String::from_utf8(b).ok());
        if let Some(full) = decoded {
            if let Some((creds, hp)) = full.rsplit_once('@') {
                let method = creds.split_once(':').map(|(m, _)| m.to_ascii_lowercase());
                let (h, p) = split_host_port(hp);
                return (method, h, p);
            }
        }
        (None, None)
    };
    let method = userinfo.and_then(|u| {
        if u.contains(':') {
            u.split_once(':').map(|(m, _)| m.to_ascii_lowercase())
        } else {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(u.trim_end_matches('='))
                .or_else(|_| {
                    base64::engine::general_purpose::STANDARD_NO_PAD
                        .decode(u.trim_end_matches('='))
                })
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .and_then(|s| s.split_once(':').map(|(m, _)| m.to_ascii_lowercase()))
        }
    });
    let (host, port) = hostport.map(split_host_port).unwrap_or((None, None));
    (method, host, port)
}

fn split_host_port(hp: &str) -> (Option<String>, Option<u16>) {
    if let Some(after) = hp.strip_prefix('[') {
        if let Some((h, tail)) = after.split_once(']') {
            let port = tail.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
            return (Some(h.to_string()), port);
        }
    }
    if let Some((h, p)) = hp.rsplit_once(':') {
        return (Some(h.to_string()), p.parse::<u16>().ok());
    }
    (None, None)
}

// ---------------------------------------------------------------------------
// VPN Gate CSV pool
// ---------------------------------------------------------------------------

/// One server row parsed from VPN Gate's `servers.csv` pool feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnGatePoolEntry {
    pub host_name: String,
    pub ip: String,
    pub score: u64,
    pub ping_ms: Option<u32>,
    pub speed_bps: u64,
    pub country_long: String,
    pub country_short: String,
    pub num_vpn_sessions: u32,
    pub uptime_ms: u64,
    pub total_users: u64,
    pub total_traffic_bytes: u64,
    pub log_type: String,
    pub operator: String,
    pub message: String,
    pub ovpn_config: String,
}

/// Parse VPN Gate `servers.csv`, deduplicating by IP (keeping highest score).
///
/// Mirrors `zero_protocol::openvpn::parse_vpngate_csv` without adding a
/// `zero-protocol` dependency edge to `zero-discovery/Cargo.toml`.
pub fn parse_vpngate_pool_csv(csv: &str) -> Result<Vec<VpnGatePoolEntry>, String> {
    let mut header_seen = false;
    let mut entries: Vec<VpnGatePoolEntry> = Vec::new();

    for raw_line in csv.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed == "*" || trimmed.starts_with("*vpn_servers") {
            continue;
        }
        if !header_seen {
            if trimmed.starts_with("#HostName") || trimmed.starts_with("HostName") {
                header_seen = true;
                continue;
            }
            return Err("missing VPN Gate CSV column header".into());
        }
        let Ok(fields) = parse_csv_row(line) else {
            continue;
        };
        if fields.len() < 15 {
            continue;
        }
        let ip = fields[1].trim();
        let b64_cfg = fields[14].trim();
        if ip.is_empty() || b64_cfg.is_empty() {
            continue;
        }
        let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64_cfg) else {
            continue;
        };
        let Ok(ovpn_config) = String::from_utf8(decoded) else {
            continue;
        };
        let ping_ms = {
            let p = fields[3].trim();
            if p.is_empty() || p == "-" {
                None
            } else {
                p.parse::<u32>().ok()
            }
        };
        let candidate = VpnGatePoolEntry {
            host_name: fields[0].trim().to_string(),
            ip: ip.to_string(),
            score: fields[2].trim().parse::<u64>().unwrap_or(0),
            ping_ms,
            speed_bps: fields[4].trim().parse::<u64>().unwrap_or(0),
            country_long: fields[5].trim().to_string(),
            country_short: fields[6].trim().to_ascii_uppercase(),
            num_vpn_sessions: fields[7].trim().parse::<u32>().unwrap_or(0),
            uptime_ms: fields[8].trim().parse::<u64>().unwrap_or(0),
            total_users: fields[9].trim().parse::<u64>().unwrap_or(0),
            total_traffic_bytes: fields[10].trim().parse::<u64>().unwrap_or(0),
            log_type: fields[11].trim().to_string(),
            operator: fields[12].trim().to_string(),
            message: fields[13].trim().to_string(),
            ovpn_config,
        };
        if let Some(existing) = entries.iter_mut().find(|e| e.ip == candidate.ip) {
            if candidate.score > existing.score {
                *existing = candidate;
            }
        } else {
            entries.push(candidate);
        }
    }

    if !header_seen {
        return Err("missing VPN Gate CSV column header".into());
    }
    Ok(entries)
}

/// Rank VPN Gate entries by preferred country, then latency ascending, then score & speed.
pub fn rank_vpngate_pool(
    entries: &[VpnGatePoolEntry],
    preferred_country: Option<&str>,
) -> Vec<VpnGatePoolEntry> {
    let pref = preferred_country.map(|s| s.trim().to_ascii_uppercase());
    let mut out = entries.to_vec();
    out.sort_by(|a, b| {
        let a_match = pref
            .as_deref()
            .is_some_and(|p| a.country_short.eq_ignore_ascii_case(p));
        let b_match = pref
            .as_deref()
            .is_some_and(|p| b.country_short.eq_ignore_ascii_case(p));
        b_match
            .cmp(&a_match)
            .then_with(|| a.ping_ms.unwrap_or(u32::MAX).cmp(&b.ping_ms.unwrap_or(u32::MAX)))
            .then_with(|| b.score.cmp(&a.score))
            .then_with(|| b.speed_bps.cmp(&a.speed_bps))
    });
    out
}

fn parse_csv_row(line: &str) -> Result<Vec<String>, String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut chars = line.chars().peekable();
    let mut in_quotes = false;
    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(ch);
            }
        } else {
            match ch {
                ',' => fields.push(std::mem::take(&mut cur)),
                '"' if cur.is_empty() => in_quotes = true,
                c => cur.push(c),
            }
        }
    }
    if in_quotes {
        return Err("unterminated quoted CSV field".into());
    }
    fields.push(cur);
    Ok(fields)
}

// ---------------------------------------------------------------------------
// Tor WebTunnel & Snowflake bridge pool
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BridgeKind {
    WebTunnel,
    Snowflake,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeEntry {
    pub kind: BridgeKind,
    pub line: String,
    pub endpoint: String,
    pub fingerprint: Option<String>,
    pub url: Option<String>,
}

/// Deduplicated round-robin picker for WebTunnel and Snowflake bridge lines.
#[derive(Debug, Clone, Default)]
pub struct BridgePool {
    entries: Vec<BridgeEntry>,
    seen_keys: HashSet<String>,
    cursor: usize,
}

impl BridgePool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_lines(text: &str) -> Self {
        let mut pool = Self::new();
        for line in text.lines() {
            pool.add_line(line);
        }
        pool
    }

    /// Add one bridge line, returning `false` if blank, comment, invalid, or duplicate.
    pub fn add_line(&mut self, raw: &str) -> bool {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return false;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        let idx = usize::from(tokens.first().is_some_and(|t| t.eq_ignore_ascii_case("bridge")));
        let (Some(&transport), Some(&endpoint)) = (tokens.get(idx), tokens.get(idx + 1)) else {
            return false;
        };
        let kind = match transport.to_ascii_lowercase().as_str() {
            "webtunnel" => BridgeKind::WebTunnel,
            "snowflake" => BridgeKind::Snowflake,
            _ => BridgeKind::Other,
        };
        let fingerprint = tokens
            .get(idx + 2)
            .filter(|t| t.len() == 40 && t.bytes().all(|b| b.is_ascii_hexdigit()))
            .map(|t| t.to_ascii_uppercase());
        let url = tokens[idx + 2..]
            .iter()
            .find_map(|t| t.strip_prefix("url="))
            .map(str::to_string);
        let dedup_key = format!(
            "{:?}|{}|{}|{}",
            kind,
            endpoint.to_ascii_lowercase(),
            fingerprint.as_deref().unwrap_or(""),
            url.as_deref().unwrap_or("")
        );
        if !self.seen_keys.insert(dedup_key) {
            return false;
        }
        self.entries.push(BridgeEntry {
            kind,
            line: trimmed.to_string(),
            endpoint: endpoint.to_string(),
            fingerprint,
            url,
        });
        true
    }

    /// Pick the next bridge in round-robin order (optionally filtered by [`BridgeKind`]).
    pub fn next_bridge(&mut self, kind: Option<BridgeKind>) -> Option<&BridgeEntry> {
        let n = self.entries.len();
        if n == 0 {
            return None;
        }
        for offset in 0..n {
            let idx = (self.cursor + offset) % n;
            if kind.is_none_or(|k| self.entries[idx].kind == k) {
                self.cursor = (idx + 1) % n;
                return Some(&self.entries[idx]);
            }
        }
        None
    }

    pub fn entries(&self) -> &[BridgeEntry] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

// ---------------------------------------------------------------------------
// Clean-IP Edge pool with failure cooldown
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeEntry {
    pub ip: String,
    pub port: u16,
    pub rtt_ms: Option<u32>,
    pub cooldown_until_secs: Option<u64>,
    pub failures: u32,
}

/// Clean-IP CDN edge selector with per-edge cooldown backoff after failures.
#[derive(Debug, Clone)]
pub struct EdgePool {
    edges: Vec<EdgeEntry>,
    cooldown_secs: u64,
}

impl Default for EdgePool {
    fn default() -> Self {
        Self::new(DEFAULT_EDGE_COOLDOWN_SECS)
    }
}

impl EdgePool {
    pub fn new(cooldown_secs: u64) -> Self {
        Self {
            edges: Vec::new(),
            cooldown_secs,
        }
    }

    /// Add an edge candidate, returning `false` if `(ip, port)` is already present or invalid.
    pub fn add_edge(&mut self, ip: impl Into<String>, port: u16, rtt_ms: Option<u32>) -> bool {
        let ip = ip.into().trim().to_string();
        if ip.is_empty() || port == 0 {
            return false;
        }
        if self.edges.iter().any(|e| e.ip == ip && e.port == port) {
            return false;
        }
        self.edges.push(EdgeEntry {
            ip,
            port,
            rtt_ms,
            cooldown_until_secs: None,
            failures: 0,
        });
        true
    }

    pub fn record_success(&mut self, ip: &str, port: u16, rtt_ms: u32) {
        if let Some(edge) = self.edges.iter_mut().find(|e| e.ip == ip && e.port == port) {
            edge.rtt_ms = Some(rtt_ms);
            edge.failures = 0;
            edge.cooldown_until_secs = None;
        }
    }

    pub fn record_failure(&mut self, ip: &str, port: u16, now_secs: u64) {
        if let Some(edge) = self.edges.iter_mut().find(|e| e.ip == ip && e.port == port) {
            edge.failures = edge.failures.saturating_add(1);
            let multiplier = u64::from(edge.failures.min(4));
            edge.cooldown_until_secs = Some(now_secs.saturating_add(self.cooldown_secs * multiplier));
        }
    }

    /// Pick the lowest-RTT edge not currently in cooldown (or soonest-expiring if all cooled down).
    pub fn pick_edge(&self, now_secs: u64) -> Option<&EdgeEntry> {
        if self.edges.is_empty() {
            return None;
        }
        let available = self
            .edges
            .iter()
            .filter(|e| e.cooldown_until_secs.is_none_or(|until| now_secs >= until))
            .min_by_key(|e| (e.rtt_ms.unwrap_or(u32::MAX), e.failures));
        available.or_else(|| {
            self.edges
                .iter()
                .min_by_key(|e| (e.cooldown_until_secs.unwrap_or(0), e.rtt_ms.unwrap_or(u32::MAX)))
        })
    }

    pub fn len(&self) -> usize {
        self.edges.len()
    }

    pub fn is_empty(&self) -> bool {
        self.edges.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_dedups_amnezia_pool_json() {
        let json = r#"{
            "entries": [
                {"name": "DE-1", "uri": "wg://priv@198.51.100.1:51820?jc=4&jmin=40", "country": "de"},
                {"name": "DUP", "uri": "wg://priv@198.51.100.1:51820?jc=4&jmin=40#other"},
                "vpn://abcdef123456",
                "[Interface]\nPrivateKey=x\n[Peer]\nEndpoint=203.0.113.5:51820\n"
            ]
        }"#;
        let entries = parse_amnezia_pool_json(json).unwrap();
        assert_eq!(entries.len(), 3);
        assert!(entries[0].is_amnezia_obfuscated);
        assert_eq!(entries[0].protocol, "amneziawg");
        assert_eq!(entries[0].country.as_deref(), Some("DE"));
        assert_eq!(entries[1].protocol, "vpn");
        assert!(!entries[2].is_amnezia_obfuscated);
        assert_eq!(entries[2].endpoint, "203.0.113.5:51820");
    }

    #[test]
    fn parses_filters_and_checks_ttl_for_outline_pool() {
        let b64_user = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode("chacha20-ietf-poly1305:pw");
        let raw = format!(
            r#"{{"results":[
                {{"id":1,"access_url":"ss://{b64_user}@198.51.100.1:8388#a","location_country_code":"DE","is_active":true}},
                {{"id":2,"access_url":"ss://{b64_user}@198.51.100.1:8388#b","location_country_code":"DE","is_active":true}},
                {{"id":3,"access_url":"ss://YWVzLTI1Ni1nY206cHc=@203.0.113.9:443","location_country_code":"NL","is_active":false}}
            ]}}"#
        );
        let pool = parse_shadowmere_json(&raw, Some(1000)).unwrap();
        assert_eq!(pool.len(), 2);
        assert_eq!(pool[0].method.as_deref(), Some("chacha20-ietf-poly1305"));
        assert_eq!(pool[0].port, Some(8388));
        assert_eq!(
            filter_outline_pool(&pool, Some("de"), Some("chacha20-ietf-poly1305"), true).len(),
            1
        );
        assert!(filter_outline_pool(&pool, Some("nl"), None, true).is_empty());
        assert_eq!(filter_outline_pool(&pool, Some("nl"), None, false).len(), 1);
        assert!(!is_outline_pool_stale(1000, 1000 + 1799));
        assert!(is_outline_pool_stale(1000, 1000 + 1800));
    }

    #[test]
    fn parses_dedups_and_ranks_vpngate_pool() {
        let cfg = base64::engine::general_purpose::STANDARD.encode("client\nremote 1.2.3.4 443\n");
        let csv = format!(
            "*vpn_servers\n\
#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n\
low,198.51.100.1,100,50,1000,US,US,1,1,1,1,2w,o,m,{cfg}\n\
high,198.51.100.1,500,50,2000,US,US,1,1,1,1,2w,o,m,{cfg}\n\
jp,203.0.113.2,200,80,5000,Japan,JP,1,1,1,1,2w,o,m,{cfg}\n\
de,203.0.113.3,300,20,3000,Germany,DE,1,1,1,1,2w,o,m,{cfg}\n\
*\n"
        );
        let parsed = parse_vpngate_pool_csv(&csv).unwrap();
        assert_eq!(parsed.len(), 3);
        let ranked_jp = rank_vpngate_pool(&parsed, Some("JP"));
        assert_eq!(ranked_jp[0].host_name, "jp");
        assert_eq!(ranked_jp[1].host_name, "de");
        assert_eq!(ranked_jp[2].host_name, "high");
    }

    #[test]
    fn bridge_pool_dedups_and_round_robins() {
        let fp = "ab".repeat(20);
        let text = format!(
            "# comment\n\
Bridge webtunnel 192.0.2.1:443 {fp} url=https://a.example/wt\n\
webtunnel 192.0.2.1:443 {fp} url=https://a.example/wt\n\
snowflake 192.0.2.2:1 {fp} front=cdn.example\n"
        );
        let mut pool = BridgePool::from_lines(&text);
        assert_eq!(pool.len(), 2);
        assert_eq!(pool.next_bridge(None).unwrap().kind, BridgeKind::WebTunnel);
        assert_eq!(pool.next_bridge(None).unwrap().kind, BridgeKind::Snowflake);
        assert_eq!(pool.next_bridge(None).unwrap().kind, BridgeKind::WebTunnel);
        assert_eq!(
            pool.next_bridge(Some(BridgeKind::Snowflake)).unwrap().endpoint,
            "192.0.2.2:1"
        );
    }

    #[test]
    fn edge_pool_cools_down_and_recovers() {
        let mut pool = EdgePool::new(60);
        assert!(pool.add_edge("198.51.100.1", 443, Some(40)));
        assert!(!pool.add_edge("198.51.100.1", 443, Some(10)));
        assert!(pool.add_edge("198.51.100.2", 443, Some(100)));

        assert_eq!(pool.pick_edge(100).unwrap().ip, "198.51.100.1");
        pool.record_failure("198.51.100.1", 443, 100);
        assert_eq!(pool.pick_edge(120).unwrap().ip, "198.51.100.2");
        assert_eq!(pool.pick_edge(161).unwrap().ip, "198.51.100.1");

        // All cooled down -> picks soonest-expiring instead of returning None.
        pool.record_failure("198.51.100.1", 443, 170); // until 290 (2x)
        pool.record_failure("198.51.100.2", 443, 170); // until 230 (1x)
        assert_eq!(pool.pick_edge(180).unwrap().ip, "198.51.100.2");

        pool.record_success("198.51.100.1", 443, 25);
        assert_eq!(pool.pick_edge(180).unwrap().ip, "198.51.100.1");
    }
}

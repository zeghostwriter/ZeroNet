//! Clean-room pure-Rust Clash / mihomo YAML proxy list importer.
//!
//! Supports the practical subset used in real Clash/mihomo subscriptions without
//! pulling any external YAML crate:
//! - Top-level `proxies:` section (or a bare YAML sequence of proxies)
//! - Block mappings and nested block mappings (`ws-opts`, `grpc-opts`,
//!   `reality-opts`, `amnezia-wg-option`, `headers`, ...)
//! - Inline flow mappings `{key: val, ...}` and flow sequences `[a, b]`
//! - Single/double-quoted strings, booleans, integers, nulls, and `#` comments
//!
//! Supported proxy types: `vless`, `vmess`, `trojan`, `ss`/`shadowsocks`,
//! `hysteria2`, `tuic`, `wireguard` (including `amnezia-wg-option`
//! `jc`/`jmin`/`jmax`/`s1`–`s4`/`h1`–`h4`), `socks5`, and `http`.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use base64::Engine as _;
use zero_core::Address;

use crate::model::*;
use crate::share_link::parse_uuid;
use crate::trojan_hash;
use crate::Diagnostic;

const MAX_FLOW_DEPTH: usize = 16;

/// Output of importing a Clash / mihomo YAML document.
#[derive(Debug, Default)]
pub struct ClashImportOutput {
    pub outbounds: Vec<Outbound>,
    pub warnings: Vec<Diagnostic>,
    pub errors: Vec<Diagnostic>,
}

impl ClashImportOutput {
    fn warn(&mut self, path: impl Into<String>, message: impl Into<String>) {
        self.warnings.push(Diagnostic {
            path: path.into(),
            message: message.into(),
        });
    }

    fn err(&mut self, path: impl Into<String>, message: impl Into<String>) {
        self.errors.push(Diagnostic {
            path: path.into(),
            message: message.into(),
        });
    }
}

/// Minimal AST for the Clash YAML subset.
#[derive(Debug, Clone, PartialEq, Eq)]
enum YamlVal {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Seq(Vec<YamlVal>),
    Map(BTreeMap<String, YamlVal>),
}

impl YamlVal {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_string_lossy(&self) -> Option<String> {
        match self {
            Self::Str(s) => Some(s.clone()),
            Self::Int(n) => Some(n.to_string()),
            Self::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            Self::Int(n) => Some(*n != 0),
            Self::Str(s) => match s.trim().to_ascii_lowercase().as_str() {
                "true" | "yes" | "on" | "1" => Some(true),
                "false" | "no" | "off" | "0" => Some(false),
                _ => None,
            },
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Int(n) if *n >= 0 => Some(*n as u64),
            Self::Str(s) => s.trim().parse::<u64>().ok(),
            _ => None,
        }
    }

    fn as_map(&self) -> Option<&BTreeMap<String, YamlVal>> {
        match self {
            Self::Map(m) => Some(m),
            _ => None,
        }
    }

    fn as_seq(&self) -> Option<&[YamlVal]> {
        match self {
            Self::Seq(s) => Some(s.as_slice()),
            _ => None,
        }
    }
}

/// Parse a Clash / mihomo YAML document and convert entries under `proxies:`
/// (or a bare YAML sequence) into compiled [`Outbound`] values.
pub fn parse_clash_yaml(yaml: &str) -> Result<ClashImportOutput, String> {
    let mut out = ClashImportOutput::default();
    let maps = parse_proxies_section(yaml)?;
    for (idx, map) in maps.iter().enumerate() {
        let path = format!("proxies[{idx}]");
        match convert_proxy_map(map) {
            Ok((outbound, warns)) => {
                for message in warns {
                    out.warn(&path, message);
                }
                out.outbounds.push(outbound);
            }
            Err(message) => out.err(path, message),
        }
    }
    Ok(out)
}

/// Parse a single Clash proxy mapping (either flow `{...}` or block YAML).
pub fn parse_clash_proxy_yaml(yaml: &str) -> Result<(Outbound, Vec<String>), String> {
    let trimmed = yaml.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return Err("empty proxy YAML".into());
    }
    let map = if trimmed.starts_with('{') {
        match parse_flow_value(trimmed, 0)? {
            (YamlVal::Map(m), _) => m,
            _ => return Err("expected a YAML mapping".into()),
        }
    } else {
        let lines = prepare_lines(trimmed);
        let (m, _) = parse_block_map(&lines, 0, lines.first().map_or(0, |l| l.indent))?;
        m
    };
    convert_proxy_map(&map)
}

fn convert_proxy_map(map: &BTreeMap<String, YamlVal>) -> Result<(Outbound, Vec<String>), String> {
    let mut warnings = Vec::new();
    let kind = get_str(map, "type")?.to_ascii_lowercase();
    let tag_str = opt_str(map, "name").unwrap_or(&kind);
    let tag: Arc<str> = Arc::from(tag_str);

    let mut stream = StreamSettings::default();
    if let Some(dp) = opt_str(map, "dialer-proxy").filter(|s| !s.is_empty()) {
        stream.sockopt.dialer_proxy = Some(Arc::from(dp));
    }

    let fp = opt_str(map, "client-fingerprint")
        .and_then(|s| match Fingerprint::parse(s) {
            Some(fp) => Some(fp),
            None => {
                warnings.push(format!("unknown client-fingerprint {s:?}; using chrome"));
                Some(Fingerprint::Chrome)
            }
        })
        .unwrap_or(Fingerprint::Chrome);
    let alpn: Vec<Box<str>> = map
        .get("alpn")
        .and_then(YamlVal::as_seq)
        .map(|seq| {
            seq.iter()
                .filter_map(YamlVal::as_string_lossy)
                .map(String::into_boxed_str)
                .collect()
        })
        .unwrap_or_default();
    let allow_insecure = opt_bool(map, "skip-cert-verify");
    let server_name = opt_str(map, "servername")
        .or_else(|| opt_str(map, "sni"))
        .filter(|s| !s.is_empty())
        .map(Arc::from);

    let build_tls = |sni: Option<Arc<str>>| {
        Security::Tls(TlsConfig {
            server_name: sni,
            alpn: alpn.clone(),
            fingerprint: fp.clone(),
            allow_insecure,
            ..TlsConfig::default()
        })
    };

    let parse_network = |warnings: &mut Vec<String>| -> Result<Transport, String> {
        let net = opt_str(map, "network").unwrap_or("tcp").to_ascii_lowercase();
        match net.as_str() {
            "" | "tcp" | "raw" => Ok(Transport::Raw),
            "ws" => {
                let opts = map.get("ws-opts").and_then(YamlVal::as_map);
                let path = opts
                    .and_then(|o| opt_str(o, "path"))
                    .unwrap_or("/");
                let headers = opts
                    .and_then(|o| o.get("headers"))
                    .and_then(YamlVal::as_map)
                    .map(extract_string_map)
                    .unwrap_or_default();
                let host = headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                    .map(|(_, v)| Arc::from(v.as_ref()));
                let early_data_len = opts
                    .and_then(|o| o.get("max-early-data"))
                    .and_then(YamlVal::as_u64)
                    .unwrap_or(0) as usize;
                Ok(Transport::WebSocket(WebSocketConfig {
                    path: Arc::from(path),
                    host,
                    headers,
                    early_data_len,
                    ..WebSocketConfig::default()
                }))
            }
            "httpupgrade" => {
                let opts = map
                    .get("httpupgrade-opts")
                    .or_else(|| map.get("ws-opts"))
                    .and_then(YamlVal::as_map);
                let path = opts.and_then(|o| opt_str(o, "path")).unwrap_or("/");
                let headers = opts
                    .and_then(|o| o.get("headers"))
                    .and_then(YamlVal::as_map)
                    .map(extract_string_map)
                    .unwrap_or_default();
                let host = headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                    .map(|(_, v)| Arc::from(v.as_ref()));
                Ok(Transport::HttpUpgrade(WebSocketConfig {
                    path: Arc::from(path),
                    host,
                    headers,
                    ..WebSocketConfig::default()
                }))
            }
            "grpc" => {
                let opts = map.get("grpc-opts").and_then(YamlVal::as_map);
                let svc = opts
                    .and_then(|o| opt_str(o, "grpc-service-name"))
                    .unwrap_or("");
                let path = if svc.is_empty() {
                    Arc::from("/")
                } else {
                    Arc::from(format!("/{}/Tun", svc.trim_matches('/')))
                };
                Ok(Transport::Grpc(WebSocketConfig {
                    path,
                    ..WebSocketConfig::default()
                }))
            }
            "xhttp" => {
                let opts = map.get("xhttp-opts").and_then(YamlVal::as_map);
                let path = opts.and_then(|o| opt_str(o, "path")).unwrap_or("/");
                let host = opts
                    .and_then(|o| opt_str(o, "host"))
                    .filter(|s| !s.is_empty())
                    .map(Arc::from);
                let xhttp_mode = opts
                    .and_then(|o| opt_str(o, "mode"))
                    .and_then(XhttpMode::parse)
                    .unwrap_or(XhttpMode::Auto);
                Ok(Transport::Xhttp(WebSocketConfig {
                    path: Arc::from(path),
                    host,
                    xhttp_mode,
                    ..WebSocketConfig::default()
                }))
            }
            other => {
                warnings.push(format!("unsupported Clash network {other:?}"));
                Err(format!("unsupported Clash network {other:?}"))
            }
        }
    };

    let protocol = match kind.as_str() {
        "vless" => {
            let address = Address::parse_host(get_str(map, "server")?);
            let port = get_port(map, "port")?;
            let uuid = parse_uuid(get_str(map, "uuid")?)?;
            let flow = match opt_str(map, "flow") {
                Some(f) => {
                    Flow::parse(f).ok_or_else(|| format!("unsupported vless flow {f:?}"))?
                }
                None => Flow::None,
            };
            stream.transport = parse_network(&mut warnings)?;
            if let Some(reality) = map.get("reality-opts").and_then(YamlVal::as_map) {
                let pubkey = decode_key_32(get_str(reality, "public-key")?, "reality-opts.public-key")?;
                let short_id = match opt_string_lossy(reality, "short-id") {
                    Some(sid) => decode_hex(&sid)?,
                    None => Vec::new(),
                };
                stream.security = Security::Reality(RealityConfig {
                    server_name: server_name.unwrap_or_else(|| Arc::from("")),
                    public_key: pubkey,
                    short_id,
                    fingerprint: fp,
                    spider_x: None,
                    mldsa65_verify: None,
                });
            } else if opt_bool(map, "tls") {
                stream.security = build_tls(server_name);
            }
            OutboundProtocol::Vless(VlessConfig {
                address,
                port,
                uuid,
                flow,
                encryption: "none".into(),
                vision_seed: None,
            })
        }
        "vmess" => {
            let address = Address::parse_host(get_str(map, "server")?);
            let port = get_port(map, "port")?;
            let uuid = parse_uuid(get_str(map, "uuid")?)?;
            let cipher = match opt_str(map, "cipher") {
                Some(c) => {
                    VmessCipher::parse(c).ok_or_else(|| format!("unsupported vmess cipher {c:?}"))?
                }
                None => VmessCipher::Auto,
            };
            if map
                .get("alterId")
                .or_else(|| map.get("alter-id"))
                .and_then(YamlVal::as_u64)
                .unwrap_or(0)
                != 0
            {
                warnings.push("legacy vmess alterId != 0 is ignored (AEAD only)".into());
            }
            stream.transport = parse_network(&mut warnings)?;
            if opt_bool(map, "tls") {
                stream.security = build_tls(server_name);
            }
            OutboundProtocol::Vmess(VmessConfig {
                address,
                port,
                uuid,
                cipher,
            })
        }
        "trojan" => {
            let address = Address::parse_host(get_str(map, "server")?);
            let port = get_port(map, "port")?;
            let password = get_string_lossy(map, "password")?;
            stream.transport = parse_network(&mut warnings)?;
            stream.security = build_tls(server_name);
            OutboundProtocol::Trojan(TrojanConfig {
                address,
                port,
                password_hash: trojan_hash(&password),
            })
        }
        "ss" | "shadowsocks" => {
            let address = Address::parse_host(get_str(map, "server")?);
            let port = get_port(map, "port")?;
            let cipher = get_str(map, "cipher")?;
            let method = ShadowsocksMethod::parse(cipher)
                .ok_or_else(|| format!("unsupported shadowsocks cipher {cipher:?}"))?;
            let password = get_string_lossy(map, "password")?.into_boxed_str();
            if let Some(plugin) = opt_str(map, "plugin").filter(|s| !s.is_empty()) {
                warnings.push(format!("shadowsocks plugin {plugin:?} is not supported"));
            }
            OutboundProtocol::Shadowsocks(ShadowsocksConfig {
                address,
                port,
                method,
                password,
                outline_prefix: None,
            })
        }
        "hysteria2" => {
            let address = Address::parse_host(get_str(map, "server")?);
            let port = get_port(map, "port")?;
            let password = get_string_lossy(map, "password")?.into_boxed_str();
            let mut obfs_password = None;
            if let Some(obfs) = opt_str(map, "obfs").filter(|s| !s.is_empty() && *s != "none") {
                if obfs.eq_ignore_ascii_case("salamander") {
                    if let Some(pw) = opt_string_lossy(map, "obfs-password").filter(|s| !s.is_empty()) {
                        obfs_password = Some(pw.clone().into_boxed_str());
                        stream.evasion.udp_salamander = Some(pw.into_boxed_str());
                    } else {
                        warnings.push("hysteria2 salamander obfs missing obfs-password".into());
                    }
                } else {
                    warnings.push(format!("unsupported hysteria2 obfs {obfs:?}"));
                }
            }
            if let Some(ports_str) = opt_str(map, "ports").filter(|s| !s.is_empty()) {
                let ranges: Vec<crate::routing::PortRange> = ports_str
                    .split(',')
                    .filter_map(crate::routing::PortRange::parse)
                    .collect();
                if !ranges.is_empty() {
                    stream.evasion.udp_hop = Some(UdpHop {
                        ports: ranges,
                        interval_secs: (30, 30),
                    });
                } else {
                    warnings.push(format!("hysteria2 ports {ports_str:?} could not be parsed"));
                }
            }
            if map.contains_key("up") || map.contains_key("down") {
                warnings.push("hysteria2 up/down bandwidth strings are not mapped".into());
            }
            stream.security = build_tls(server_name);
            OutboundProtocol::Hysteria2(Hysteria2Config {
                address,
                port,
                password,
                obfs_password,
            })
        }
        "tuic" => {
            let address = Address::parse_host(get_str(map, "server")?);
            let port = get_port(map, "port")?;
            let uuid = parse_uuid(get_str(map, "uuid")?)?;
            let password = get_string_lossy(map, "password")?.into_boxed_str();
            for field in [
                "congestion-controller",
                "udp-relay-mode",
                "disable-sni",
                "reduce-rtt",
            ] {
                if map.contains_key(field) {
                    warnings.push(format!("tuic field {field:?} is not mapped"));
                }
            }
            stream.security = build_tls(server_name);
            OutboundProtocol::Tuic(TuicConfig {
                address,
                port,
                uuid,
                password,
            })
        }
        "wireguard" => parse_wireguard(map, &mut warnings)?,
        "socks5" => {
            let address = Address::parse_host(get_str(map, "server")?);
            let port = get_port(map, "port")?;
            let auth = parse_basic_auth(map)?;
            if opt_bool(map, "tls") {
                stream.security = build_tls(server_name);
            }
            OutboundProtocol::Socks(SocksConfig {
                address,
                port,
                auth,
                http: false,
            })
        }
        "http" => {
            let address = Address::parse_host(get_str(map, "server")?);
            let port = get_port(map, "port")?;
            let auth = parse_basic_auth(map)?;
            if opt_bool(map, "tls") {
                stream.security = build_tls(server_name);
            }
            OutboundProtocol::Socks(SocksConfig {
                address,
                port,
                auth,
                http: true,
            })
        }
        other => return Err(format!("unsupported Clash proxy type {other:?}")),
    };

    let outbound = Outbound {
        tag,
        protocol,
        stream,
        mux: MuxConfig::default(),
    };
    outbound.validate()?;
    Ok((outbound, warnings))
}

fn parse_wireguard(
    map: &BTreeMap<String, YamlVal>,
    warnings: &mut Vec<String>,
) -> Result<OutboundProtocol, String> {
    let address = Address::parse_host(get_str(map, "server")?);
    let port = get_port(map, "port")?;
    let private_key = decode_key_32(get_str(map, "private-key")?, "private-key")?;
    let peer_public_key = decode_key_32(get_str(map, "public-key")?, "public-key")?;
    let preshared_key = match opt_str(map, "pre-shared-key")
        .or_else(|| opt_str(map, "psk"))
        .filter(|s| !s.is_empty())
    {
        Some(psk) => Some(decode_key_32(psk, "pre-shared-key")?),
        None => None,
    };
    let tunnel_address = opt_str(map, "ip")
        .or_else(|| opt_str(map, "ipv6"))
        .and_then(|s| s.split('/').next())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
        .unwrap_or_else(|| {
            warnings.push("wireguard missing ip; defaulting to 172.16.0.2".into());
            IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2))
        });
    let reserved = parse_reserved(map.get("reserved"), warnings);
    if map.contains_key("mtu") {
        warnings.push("wireguard mtu is not mapped".into());
    }

    let awg = map.get("amnezia-wg-option").and_then(YamlVal::as_map);
    let awg_u16 = |k: &str| {
        awg.and_then(|m| m.get(k))
            .and_then(YamlVal::as_u64)
            .unwrap_or(0) as u16
    };
    let awg_hdr = |k: &str, default: u32| -> Result<AmneziaHeaderRange, String> {
        let Some(v) = awg.and_then(|m| m.get(k)) else {
            return Ok(AmneziaHeaderRange {
                min: default,
                max: default,
            });
        };
        match v {
            YamlVal::Int(n) if *n >= 0 && u32::try_from(*n).is_ok() => {
                let val = *n as u32;
                Ok(AmneziaHeaderRange { min: val, max: val })
            }
            YamlVal::Str(s) => {
                let r = RangeU32::parse(s)
                    .ok_or_else(|| format!("invalid amnezia-wg-option.{k}: {s:?}"))?;
                Ok(AmneziaHeaderRange {
                    min: r.min,
                    max: r.max,
                })
            }
            _ => Err(format!("invalid amnezia-wg-option.{k}")),
        }
    };

    Ok(OutboundProtocol::AmneziaWireguard(AmneziaWireguardConfig {
        address,
        port,
        private_key,
        peer_public_key,
        preshared_key,
        tunnel_address,
        persistent_keepalive: map
            .get("persistent-keepalive")
            .and_then(YamlVal::as_u64)
            .map(|v| v as u16),
        junk_count: awg_u16("jc"),
        junk_min: awg_u16("jmin"),
        junk_max: awg_u16("jmax"),
        s1: awg_u16("s1"),
        s2: awg_u16("s2"),
        s3: awg_u16("s3"),
        s4: awg_u16("s4"),
        h1: awg_hdr("h1", 1)?,
        h2: awg_hdr("h2", 2)?,
        h3: awg_hdr("h3", 3)?,
        h4: awg_hdr("h4", 4)?,
        reserved,
        has_wireguard: true,
        route: WarpRoute::WireGuard,
        masque: None,
        exits: Vec::new(),
        hybrid: HybridMode::WarpFirst,
        prefer_exit: false,
        inner: None,
    }))
}

fn parse_basic_auth(map: &BTreeMap<String, YamlVal>) -> Result<Option<SocksCredential>, String> {
    let user = opt_string_lossy(map, "username").filter(|s| !s.is_empty());
    let pass = opt_string_lossy(map, "password").filter(|s| !s.is_empty());
    match (user, pass) {
        (Some(u), Some(p)) => Ok(Some(SocksCredential {
            username: u.into_boxed_str(),
            password: p.into_boxed_str(),
        })),
        (None, None) => Ok(None),
        _ => Err("username and password must both be set when using auth".into()),
    }
}

fn extract_string_map(map: &BTreeMap<String, YamlVal>) -> BTreeMap<Box<str>, Box<str>> {
    map.iter()
        .filter_map(|(k, v)| {
            v.as_string_lossy()
                .map(|val| (k.clone().into_boxed_str(), val.into_boxed_str()))
        })
        .collect()
}

fn parse_reserved(value: Option<&YamlVal>, warnings: &mut Vec<String>) -> [u8; 3] {
    let Some(v) = value else {
        return [0; 3];
    };
    match v {
        YamlVal::Seq(seq) if seq.len() == 3 => {
            let mut out = [0u8; 3];
            for (i, item) in seq.iter().enumerate() {
                out[i] = item.as_u64().unwrap_or(0).min(255) as u8;
            }
            out
        }
        YamlVal::Str(s) => {
            if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(s.trim()) {
                if bytes.len() == 3 {
                    return [bytes[0], bytes[1], bytes[2]];
                }
            }
            warnings.push("wireguard reserved must be 3 bytes or base64(3 bytes)".into());
            [0; 3]
        }
        _ => {
            warnings.push("wireguard reserved ignored".into());
            [0; 3]
        }
    }
}

fn decode_key_32(raw: &str, field: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
        .map_err(|_| format!("{field} is not valid base64"))?;
    decoded
        .try_into()
        .map_err(|_| format!("{field} must decode to exactly 32 bytes"))
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(Vec::new());
    }
    if s.len() % 2 != 0 {
        return Err(format!("short-id hex has odd length: {s:?}"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| format!("invalid hex {s:?}")))
        .collect()
}

fn get_str<'a>(map: &'a BTreeMap<String, YamlVal>, key: &str) -> Result<&'a str, String> {
    opt_str(map, key)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| format!("missing or empty string field {key:?}"))
}

fn get_string_lossy(map: &BTreeMap<String, YamlVal>, key: &str) -> Result<String, String> {
    opt_string_lossy(map, key)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| format!("missing or empty field {key:?}"))
}

fn opt_str<'a>(map: &'a BTreeMap<String, YamlVal>, key: &str) -> Option<&'a str> {
    map.get(key).and_then(YamlVal::as_str)
}

fn opt_string_lossy(map: &BTreeMap<String, YamlVal>, key: &str) -> Option<String> {
    map.get(key).and_then(YamlVal::as_string_lossy)
}

fn opt_bool(map: &BTreeMap<String, YamlVal>, key: &str) -> bool {
    map.get(key).and_then(YamlVal::as_bool).unwrap_or(false)
}

fn get_port(map: &BTreeMap<String, YamlVal>, key: &str) -> Result<u16, String> {
    let p = map
        .get(key)
        .and_then(YamlVal::as_u64)
        .ok_or_else(|| format!("missing integer field {key:?}"))?;
    let port = u16::try_from(p).map_err(|_| format!("{key} out of range: {p}"))?;
    if port == 0 {
        return Err(format!("{key} must be 1..=65535"));
    }
    Ok(port)
}

// ------------------------------------------------------------ pure-Rust YAML

#[derive(Debug, Clone)]
struct Line<'a> {
    indent: usize,
    text: &'a str,
}

fn prepare_lines(input: &str) -> Vec<Line<'_>> {
    input
        .trim_start_matches('\u{feff}')
        .lines()
        .filter_map(|raw| {
            let trimmed_end = raw.trim_end_matches('\r');
            let no_comment = strip_inline_comment(trimmed_end);
            let trimmed = no_comment.trim();
            if trimmed.is_empty() || trimmed == "---" || trimmed == "..." {
                return None;
            }
            let indent = no_comment.len() - no_comment.trim_start_matches(' ').len();
            Some(Line {
                indent,
                text: trimmed,
            })
        })
        .collect()
}

fn strip_inline_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 1;
                } else {
                    in_single = false;
                }
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b'#' if i == 0 || bytes[i - 1].is_ascii_whitespace() => return &line[..i],
                _ => {}
            }
        }
        i += 1;
    }
    line
}

fn parse_proxies_section(input: &str) -> Result<Vec<BTreeMap<String, YamlVal>>, String> {
    let lines = prepare_lines(input);
    if lines.is_empty() {
        return Ok(Vec::new());
    }
    // Bare YAML sequence of proxies with no `proxies:` header.
    if lines[0].indent == 0 && (lines[0].text == "-" || lines[0].text.starts_with("- ")) {
        let (seq, _) = parse_block_seq(&lines, 0, 0)?;
        return seq_into_maps(seq);
    }

    let mut i = 0;
    while i < lines.len() {
        let line = &lines[i];
        if line.indent == 0 {
            if let Some((k, rest)) = split_key_value(line.text) {
                if unquote_key(k) == "proxies" {
                    let rest = rest.trim();
                    if rest.starts_with('[') {
                        let (val, _) = parse_flow_value(rest, 0)?;
                        return match val {
                            YamlVal::Seq(seq) => seq_into_maps(seq),
                            _ => Err("`proxies` must be a sequence".into()),
                        };
                    }
                    if !rest.is_empty() {
                        return if matches!(rest, "null" | "~") {
                            Ok(Vec::new())
                        } else {
                            Err("`proxies` must be a sequence".into())
                        };
                    }
                    if i + 1 >= lines.len() {
                        return Ok(Vec::new());
                    }
                    let seq_indent = lines[i + 1].indent;
                    if lines[i + 1].text != "-" && !lines[i + 1].text.starts_with("- ") {
                        return Ok(Vec::new());
                    }
                    let (seq, _) = parse_block_seq(&lines, i + 1, seq_indent)?;
                    return seq_into_maps(seq);
                }
            }
        }
        i += 1;
    }
    Err("no `proxies:` section found in Clash YAML".into())
}

fn seq_into_maps(seq: Vec<YamlVal>) -> Result<Vec<BTreeMap<String, YamlVal>>, String> {
    let mut maps = Vec::with_capacity(seq.len());
    for item in seq {
        match item {
            YamlVal::Map(m) => maps.push(m),
            _ => return Err("each proxy entry must be a mapping".into()),
        }
    }
    Ok(maps)
}

fn parse_block_seq(
    lines: &[Line<'_>],
    mut i: usize,
    seq_indent: usize,
) -> Result<(Vec<YamlVal>, usize), String> {
    let mut items = Vec::new();
    while i < lines.len() {
        let line = &lines[i];
        if line.indent < seq_indent {
            break;
        }
        if line.indent > seq_indent {
            break;
        }
        let after_dash = if line.text == "-" {
            ""
        } else if let Some(rest) = line.text.strip_prefix("- ") {
            rest.trim()
        } else {
            break;
        };

        if after_dash.is_empty() {
            i += 1;
            if i < lines.len() && lines[i].indent > seq_indent {
                let (val, next) = parse_nested_block(lines, i, lines[i].indent)?;
                items.push(val);
                i = next;
            } else {
                items.push(YamlVal::Null);
            }
        } else if after_dash.starts_with('{') || after_dash.starts_with('[') {
            let (val, _) = parse_flow_value(after_dash, 0)?;
            items.push(val);
            i += 1;
        } else if let Some((k, v)) = split_key_value(after_dash) {
            let mut map = BTreeMap::new();
            let key = unquote_key(k);
            let val_indent = line.indent + 2;
            let v_trimmed = v.trim();
            i += 1;
            if v_trimmed.is_empty() {
                if i < lines.len() && lines[i].indent > seq_indent {
                    let (nested, next) = parse_nested_block(lines, i, lines[i].indent)?;
                    map.insert(key, nested);
                    i = next;
                } else {
                    map.insert(key, YamlVal::Null);
                }
            } else {
                map.insert(key, parse_scalar_or_flow(v_trimmed)?);
            }
            if i < lines.len() && lines[i].indent > seq_indent {
                let map_indent = lines[i].indent.min(val_indent);
                let (rest_map, next) = parse_block_map(lines, i, map_indent)?;
                for (rk, rv) in rest_map {
                    map.insert(rk, rv);
                }
                i = next;
            }
            items.push(YamlVal::Map(map));
        } else {
            items.push(parse_scalar_or_flow(after_dash)?);
            i += 1;
        }
    }
    Ok((items, i))
}

fn parse_nested_block(
    lines: &[Line<'_>],
    i: usize,
    indent: usize,
) -> Result<(YamlVal, usize), String> {
    if lines[i].text == "-" || lines[i].text.starts_with("- ") {
        let (seq, next) = parse_block_seq(lines, i, indent)?;
        Ok((YamlVal::Seq(seq), next))
    } else {
        let (map, next) = parse_block_map(lines, i, indent)?;
        Ok((YamlVal::Map(map), next))
    }
}

fn parse_block_map(
    lines: &[Line<'_>],
    mut i: usize,
    map_indent: usize,
) -> Result<(BTreeMap<String, YamlVal>, usize), String> {
    let mut map = BTreeMap::new();
    while i < lines.len() {
        let line = &lines[i];
        if line.indent < map_indent {
            break;
        }
        if line.indent > map_indent {
            break;
        }
        if line.text == "-" || line.text.starts_with("- ") {
            break;
        }
        let Some((k, v)) = split_key_value(line.text) else {
            return Err(format!("expected key: value at {:?}", line.text));
        };
        let key = unquote_key(k);
        let v_trimmed = v.trim();
        i += 1;
        if v_trimmed.is_empty() {
            if i < lines.len()
                && (lines[i].indent > map_indent
                    || (lines[i].indent == map_indent
                        && (lines[i].text == "-" || lines[i].text.starts_with("- "))))
            {
                let (nested, next) = parse_nested_block(lines, i, lines[i].indent)?;
                map.insert(key, nested);
                i = next;
            } else {
                map.insert(key, YamlVal::Null);
            }
        } else {
            map.insert(key, parse_scalar_or_flow(v_trimmed)?);
        }
    }
    Ok((map, i))
}

fn split_key_value(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 1;
                } else {
                    in_single = false;
                }
            }
        } else {
            match b {
                b'"' => in_double = true,
                b'\'' => in_single = true,
                b':' if i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace() => {
                    return Some((s[..i].trim(), &s[i + 1..]));
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn unquote_key(k: &str) -> String {
    let t = k.trim();
    if let Some(s) = parse_quoted_string(t) {
        s
    } else {
        t.to_string()
    }
}

fn parse_scalar_or_flow(s: &str) -> Result<YamlVal, String> {
    let t = s.trim();
    if t.starts_with('{') || t.starts_with('[') {
        let (val, _) = parse_flow_value(t, 0)?;
        return Ok(val);
    }
    Ok(parse_scalar(t))
}

fn parse_scalar(t: &str) -> YamlVal {
    if let Some(s) = parse_quoted_string(t) {
        return YamlVal::Str(s);
    }
    match t {
        "" | "null" | "NULL" | "Null" | "~" => YamlVal::Null,
        "true" | "True" | "TRUE" => YamlVal::Bool(true),
        "false" | "False" | "FALSE" => YamlVal::Bool(false),
        other => {
            if let Ok(n) = other.parse::<i64>() {
                YamlVal::Int(n)
            } else {
                YamlVal::Str(other.to_string())
            }
        }
    }
}

fn parse_quoted_string(s: &str) -> Option<String> {
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return Some(s[1..s.len() - 1].replace("''", "'"));
    }
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let inner = &s[1..s.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('\\') => out.push('\\'),
                    Some('"') => out.push('"'),
                    Some(other) => out.push(other),
                    None => break,
                }
            } else {
                out.push(c);
            }
        }
        return Some(out);
    }
    None
}

fn parse_flow_value(input: &str, depth: usize) -> Result<(YamlVal, &str), String> {
    if depth > MAX_FLOW_DEPTH {
        return Err("YAML flow nesting limit exceeded".into());
    }
    let s = input.trim_start();
    if let Some(rest) = s.strip_prefix('{') {
        return parse_flow_map(rest, depth + 1);
    }
    if let Some(rest) = s.strip_prefix('[') {
        return parse_flow_seq(rest, depth + 1);
    }
    if s.starts_with('"') || s.starts_with('\'') {
        let (q, rest) = take_flow_quoted(s)?;
        return Ok((YamlVal::Str(q), rest));
    }
    let end = s
        .find(|c| matches!(c, ',' | '}' | ']'))
        .unwrap_or(s.len());
    Ok((parse_scalar(s[..end].trim()), &s[end..]))
}

fn parse_flow_map(mut rest: &str, depth: usize) -> Result<(YamlVal, &str), String> {
    let mut map = BTreeMap::new();
    loop {
        rest = rest.trim_start();
        if let Some(after) = rest.strip_prefix('}') {
            return Ok((YamlVal::Map(map), after));
        }
        if rest.is_empty() {
            return Err("unterminated flow mapping `{`".into());
        }
        let (key, after_key) = if rest.starts_with('"') || rest.starts_with('\'') {
            take_flow_quoted(rest)?
        } else {
            let end = rest
                .find(':')
                .ok_or_else(|| "expected `:` in flow mapping".to_string())?;
            (rest[..end].trim().to_string(), &rest[end..])
        };
        let after_colon = after_key
            .trim_start()
            .strip_prefix(':')
            .ok_or_else(|| "expected `:` after flow mapping key".to_string())?;
        let (val, next) = parse_flow_value(after_colon, depth)?;
        map.insert(key, val);
        rest = next.trim_start();
        if let Some(after_comma) = rest.strip_prefix(',') {
            rest = after_comma;
            continue;
        }
        if let Some(after_close) = rest.strip_prefix('}') {
            return Ok((YamlVal::Map(map), after_close));
        }
        return Err(format!("expected `,` or `}}` in flow mapping near {rest:?}"));
    }
}

fn parse_flow_seq(mut rest: &str, depth: usize) -> Result<(YamlVal, &str), String> {
    let mut seq = Vec::new();
    loop {
        rest = rest.trim_start();
        if let Some(after) = rest.strip_prefix(']') {
            return Ok((YamlVal::Seq(seq), after));
        }
        if rest.is_empty() {
            return Err("unterminated flow sequence `[`".into());
        }
        let (val, next) = parse_flow_value(rest, depth)?;
        seq.push(val);
        rest = next.trim_start();
        if let Some(after_comma) = rest.strip_prefix(',') {
            rest = after_comma;
            continue;
        }
        if let Some(after_close) = rest.strip_prefix(']') {
            return Ok((YamlVal::Seq(seq), after_close));
        }
        return Err(format!("expected `,` or `]` in flow sequence near {rest:?}"));
    }
}

fn take_flow_quoted(s: &str) -> Result<(String, &str), String> {
    let bytes = s.as_bytes();
    let quote = bytes[0];
    let mut i = 1;
    while i < bytes.len() {
        let b = bytes[i];
        if quote == b'"' && b == b'\\' {
            i += 2;
            continue;
        }
        if quote == b'\'' && b == b'\'' && bytes.get(i + 1) == Some(&b'\'') {
            i += 2;
            continue;
        }
        if b == quote {
            let token = &s[..=i];
            let unquoted = parse_quoted_string(token).unwrap_or_default();
            return Ok((unquoted, &s[i + 1..]));
        }
        i += 1;
    }
    Err("unterminated quoted string in YAML flow".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_b64(byte: u8) -> String {
        base64::engine::general_purpose::STANDARD.encode([byte; 32])
    }

    #[test]
    fn imports_block_and_inline_clash_proxies_with_amnezia_wg() {
        let k1 = key_b64(1);
        let k2 = key_b64(2);
        let yaml = format!(
            r#"
mixed-port: 7890
proxies:
  - name: "vless-reality"
    type: vless
    server: vless.example.com
    port: 443
    uuid: 00000000-0000-0000-0000-000000000001
    tls: true
    flow: xtls-rprx-vision
    servername: www.example.com
    client-fingerprint: chrome
    reality-opts:
      public-key: {k1}
      short-id: "01ab"
  - {{name: vmess-ws, type: vmess, server: vm.example.com, port: 443, uuid: 00000000-0000-0000-0000-000000000001, alterId: 0, cipher: auto, tls: true, network: ws, ws-opts: {{path: /ws, headers: {{Host: cdn.example.com}}}}}}
  - name: trojan-grpc
    type: trojan
    server: tr.example.com
    port: 443
    password: secret
    sni: tr.example.com
    network: grpc
    grpc-opts:
      grpc-service-name: gun
  - {{name: ss-node, type: ss, server: 192.0.2.10, port: 8388, cipher: chacha20-ietf-poly1305, password: pw}}
  - name: hy2-node
    type: hysteria2
    server: hy.example.com
    port: 443
    password: pw
    obfs: salamander
    obfs-password: obfspw
    sni: hy.example.com
    alpn:
      - h3
    skip-cert-verify: true
  - name: tuic-node
    type: tuic
    server: tuic.example.com
    port: 8443
    uuid: 00000000-0000-0000-0000-000000000001
    password: pw
    sni: tuic.example.com
    alpn: [h3]
  - name: awg-node
    type: wireguard
    server: 192.0.2.20
    port: 51820
    ip: 172.16.0.2
    private-key: {k1}
    public-key: {k2}
    reserved: [9, 8, 7]
    amnezia-wg-option:
      jc: 5
      jmin: 10
      jmax: 60
      s1: 15
      s2: 25
      h1: 100
      h2: 200-250
      h3: 300
      h4: 400
  - {{name: socks-node, type: socks5, server: 127.0.0.1, port: 1080, username: u, password: p}}
  - {{name: http-node, type: http, server: 127.0.0.1, port: 8080}}
proxy-groups:
  - name: auto
    type: select
"#
        );

        let out = parse_clash_yaml(&yaml).unwrap();
        assert!(out.errors.is_empty(), "errors: {:?}", out.errors);
        assert_eq!(out.outbounds.len(), 9);
        assert!(matches!(out.outbounds[0].protocol, OutboundProtocol::Vless(_)));
        assert!(matches!(out.outbounds[1].protocol, OutboundProtocol::Vmess(_)));
        assert!(matches!(
            out.outbounds[2].stream.transport,
            Transport::Grpc(ref g) if g.path.as_ref() == "/gun/Tun"
        ));
        assert!(matches!(out.outbounds[3].protocol, OutboundProtocol::Shadowsocks(_)));
        assert!(matches!(
            out.outbounds[4].protocol,
            OutboundProtocol::Hysteria2(ref h) if h.obfs_password.as_deref() == Some("obfspw")
        ));
        assert!(matches!(out.outbounds[5].protocol, OutboundProtocol::Tuic(_)));
        match &out.outbounds[6].protocol {
            OutboundProtocol::AmneziaWireguard(wg) => {
                assert_eq!(wg.junk_count, 5);
                assert_eq!((wg.junk_min, wg.junk_max), (10, 60));
                assert_eq!((wg.s1, wg.s2), (15, 25));
                assert_eq!(wg.h1, AmneziaHeaderRange { min: 100, max: 100 });
                assert_eq!(wg.h2, AmneziaHeaderRange { min: 200, max: 250 });
                assert_eq!(wg.h3, AmneziaHeaderRange { min: 300, max: 300 });
                assert_eq!(wg.h4, AmneziaHeaderRange { min: 400, max: 400 });
                assert_eq!(wg.reserved, [9, 8, 7]);
            }
            other => panic!("expected AmneziaWireguard, got {other:?}"),
        }
        assert!(matches!(
            out.outbounds[7].protocol,
            OutboundProtocol::Socks(ref s) if !s.http && s.auth.is_some()
        ));
        assert!(matches!(
            out.outbounds[8].protocol,
            OutboundProtocol::Socks(ref s) if s.http
        ));
    }

    #[test]
    fn handles_bare_sequence_quoted_comments_and_errors() {
        let yaml = r#"
# comment line
- name: 'ok #1'
  type: ss
  server: 192.0.2.1
  port: 8388
  cipher: aes-128-gcm
  password: "a:b#c" # trailing comment
- {name: bad, type: unsupported, server: 192.0.2.2, port: 443}
- {name: broken-wg, type: wireguard, server: 192.0.2.3, port: 51820}
"#;
        let out = parse_clash_yaml(yaml).unwrap();
        assert_eq!(out.outbounds.len(), 1);
        assert_eq!(out.outbounds[0].tag.as_ref(), "ok #1");
        assert_eq!(out.errors.len(), 2);
        assert!(parse_clash_yaml("dns:\n  enable: true\n").is_err());
        assert!(parse_clash_proxy_yaml("{unterminated").is_err());
    }
}

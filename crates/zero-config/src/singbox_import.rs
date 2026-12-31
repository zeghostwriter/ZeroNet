//! Importer converting sing-box / Lantern-box outbound JSON objects and arrays
//! into compiled [`Outbound`] values with honest diagnostics.
//!
//! Supported outbound types: `vless`, `vmess`, `trojan`, `shadowsocks`,
//! `hysteria2`, `tuic`, `wireguard`, `socks`, `http`, `anytls`, `direct`, and
//! `block`. Unknown or unsupported fields/types produce explicit warnings or
//! errors and never panic.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use base64::Engine as _;
use serde_json::Value;
use zero_core::Address;

use crate::model::*;
use crate::share_link::parse_uuid;
use crate::trojan_hash;
use crate::Diagnostic;

/// Result of importing a sing-box outbound list or full configuration.
#[derive(Debug, Default)]
pub struct SingboxImportOutput {
    pub outbounds: Vec<Outbound>,
    pub warnings: Vec<Diagnostic>,
    pub errors: Vec<Diagnostic>,
}

impl SingboxImportOutput {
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

/// Parse a sing-box JSON document containing either a single outbound object,
/// an array of outbound objects, or a full config with an `"outbounds"` array.
pub fn parse_singbox_json(text: &str) -> Result<SingboxImportOutput, String> {
    let value: Value = serde_json::from_str(text).map_err(|e| format!("invalid JSON: {e}"))?;
    Ok(parse_singbox_outbounds(&value))
}

/// Convert a sing-box JSON value (single outbound, array, or `{"outbounds":[...]}`).
pub fn parse_singbox_outbounds(value: &Value) -> SingboxImportOutput {
    let mut out = SingboxImportOutput::default();
    let items: Vec<(String, &Value)> = match value {
        Value::Array(arr) => arr
            .iter()
            .enumerate()
            .map(|(i, v)| (format!("outbounds[{i}]"), v))
            .collect(),
        Value::Object(map) => {
            if let Some(arr) = map.get("outbounds").and_then(Value::as_array) {
                arr.iter()
                    .enumerate()
                    .map(|(i, v)| (format!("outbounds[{i}]"), v))
                    .collect()
            } else if map.contains_key("type") {
                vec![("outbound".to_string(), value)]
            } else {
                out.err(
                    "$",
                    "expected an outbound object with `type`, an array, or `{\"outbounds\": [...]}`",
                );
                return out;
            }
        }
        _ => {
            out.err("$", "sing-box input must be a JSON object or array");
            return out;
        }
    };

    for (path, item) in items {
        let kind = item
            .get("type")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase());
        if matches!(kind.as_deref(), Some("selector" | "urltest" | "dns")) {
            out.warn(
                path,
                format!(
                    "skipping routing/meta outbound type {:?}",
                    kind.unwrap_or_default()
                ),
            );
            continue;
        }
        match parse_singbox_outbound(item) {
            Ok((outbound, warns)) => {
                for message in warns {
                    out.warn(&path, message);
                }
                out.outbounds.push(outbound);
            }
            Err(message) => out.err(path, message),
        }
    }
    out
}

/// Convert a single sing-box / Lantern-box outbound JSON object into an
/// [`Outbound`] plus non-fatal warnings for ignored or approximated fields.
pub fn parse_singbox_outbound(value: &Value) -> Result<(Outbound, Vec<String>), String> {
    let obj = value
        .as_object()
        .ok_or_else(|| "outbound must be a JSON object".to_string())?;
    let mut warnings = Vec::new();
    let kind = required_str(obj, "type")?.to_ascii_lowercase();
    let tag_str = opt_str(obj, "tag").unwrap_or(&kind);
    let tag: Arc<str> = Arc::from(tag_str);

    let mut stream = StreamSettings::default();
    if let Some(detour) = opt_str(obj, "detour").filter(|s| !s.is_empty()) {
        stream.sockopt.dialer_proxy = Some(Arc::from(detour));
    }
    if let Some(mark) = obj.get("routing_mark").and_then(Value::as_u64) {
        if let Ok(m) = u32::try_from(mark) {
            stream.sockopt.mark = Some(m);
        } else {
            warnings.push(format!("routing_mark {mark} exceeds u32"));
        }
    }
    if let Some(iface) = opt_str(obj, "bind_interface").filter(|s| !s.is_empty()) {
        stream.sockopt.bind_interface = Some(Arc::from(iface));
    }
    if opt_bool(obj, "tcp_fast_open") {
        stream.sockopt.tcp_fast_open = true;
    }

    let mut mux = MuxConfig::default();
    if let Some(m) = obj.get("multiplex").and_then(Value::as_object) {
        if opt_bool(m, "enabled") {
            if kind == "vless" {
                mux.enabled = true;
                mux.max_concurrency = opt_u64(m, "max_connections")
                    .or_else(|| opt_u64(m, "max_streams"))
                    .unwrap_or(8)
                    .min(u16::MAX as u64) as u16;
            } else {
                warnings.push(format!("multiplex is ignored for outbound type {kind:?}"));
            }
        }
    }

    if let Some(tls_val) = obj.get("tls") {
        stream.security = parse_tls(tls_val, &mut warnings)?;
    }
    if let Some(transport_val) = obj.get("transport") {
        stream.transport = parse_transport(transport_val, &mut warnings)?;
    }

    let protocol = match kind.as_str() {
        "direct" => {
            let domain_strategy = opt_str(obj, "domain_strategy")
                .and_then(parse_singbox_domain_strategy)
                .unwrap_or(DomainStrategy::AsIs);
            if obj.contains_key("override_address") || obj.contains_key("override_port") {
                warnings.push("direct override_address/override_port not mapped".into());
            }
            OutboundProtocol::Freedom { domain_strategy }
        }
        "block" => OutboundProtocol::Blackhole { response: None },
        "vless" => {
            let address = Address::parse_host(required_str(obj, "server")?);
            let port = required_port(obj, "server_port")?;
            let uuid = parse_uuid(required_str(obj, "uuid")?)?;
            let flow = match opt_str(obj, "flow") {
                Some(f) => Flow::parse(f)
                    .ok_or_else(|| format!("unsupported vless flow {f:?}"))?,
                None => Flow::None,
            };
            if let Some(pe) = opt_str(obj, "packet_encoding").filter(|s| !s.is_empty()) {
                warnings.push(format!("vless packet_encoding {pe:?} is not mapped"));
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
            let address = Address::parse_host(required_str(obj, "server")?);
            let port = required_port(obj, "server_port")?;
            let uuid = parse_uuid(required_str(obj, "uuid")?)?;
            let cipher = match opt_str(obj, "security") {
                Some(s) => VmessCipher::parse(s)
                    .ok_or_else(|| format!("unsupported vmess security {s:?}"))?,
                None => VmessCipher::Auto,
            };
            if opt_u64(obj, "alter_id").unwrap_or(0) != 0 {
                warnings.push("legacy vmess alter_id != 0 is ignored (AEAD only)".into());
            }
            if obj.get("global_padding").is_some() || obj.get("authenticated_length").is_some() {
                warnings.push("vmess global_padding/authenticated_length not mapped".into());
            }
            OutboundProtocol::Vmess(VmessConfig {
                address,
                port,
                uuid,
                cipher,
            })
        }
        "trojan" => {
            let address = Address::parse_host(required_str(obj, "server")?);
            let port = required_port(obj, "server_port")?;
            let password = required_str(obj, "password")?;
            OutboundProtocol::Trojan(TrojanConfig {
                address,
                port,
                password_hash: trojan_hash(password),
            })
        }
        "shadowsocks" => {
            let address = Address::parse_host(required_str(obj, "server")?);
            let port = required_port(obj, "server_port")?;
            let method_str = required_str(obj, "method")?;
            let method = ShadowsocksMethod::parse(method_str)
                .ok_or_else(|| format!("unsupported shadowsocks method {method_str:?}"))?;
            let password = required_str(obj, "password")?.into();
            if let Some(plugin) = opt_str(obj, "plugin").filter(|s| !s.is_empty()) {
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
            let address = Address::parse_host(required_str(obj, "server")?);
            let port = required_port(obj, "server_port")?;
            let password = required_str(obj, "password")?.into();
            let mut obfs_password = None;
            if let Some(obfs) = obj.get("obfs").and_then(Value::as_object) {
                match opt_str(obfs, "type").unwrap_or("") {
                    "" | "none" => {}
                    "salamander" => {
                        if let Some(pw) = opt_str(obfs, "password").filter(|s| !s.is_empty()) {
                            obfs_password = Some(pw.into());
                            stream.evasion.udp_salamander = Some(pw.into());
                        } else {
                            warnings.push("hysteria2 salamander obfs missing password".into());
                        }
                    }
                    other => warnings.push(format!("unsupported hysteria2 obfs type {other:?}")),
                }
            }
            let up = opt_u64(obj, "up_mbps").unwrap_or(0);
            let down = opt_u64(obj, "down_mbps").unwrap_or(0);
            if up > 0 || down > 0 {
                stream.evasion.quic = Some(QuicParams {
                    up_bytes_per_sec: up.saturating_mul(125_000),
                    down_bytes_per_sec: down.saturating_mul(125_000),
                    ..QuicParams::default()
                });
            }
            if !matches!(stream.security, Security::Tls(_)) {
                warnings.push("hysteria2 requires TLS; enabled default TLS settings".into());
                stream.security = Security::Tls(TlsConfig::default());
            }
            OutboundProtocol::Hysteria2(Hysteria2Config {
                address,
                port,
                password,
                obfs_password,
            })
        }
        "tuic" => {
            let address = Address::parse_host(required_str(obj, "server")?);
            let port = required_port(obj, "server_port")?;
            let uuid = parse_uuid(required_str(obj, "uuid")?)?;
            let password = required_str(obj, "password")?.into();
            for field in [
                "congestion_control",
                "udp_relay_mode",
                "zero_rtt_handshake",
                "heartbeat",
            ] {
                if obj.contains_key(field) {
                    warnings.push(format!("tuic field {field:?} is not mapped"));
                }
            }
            if !matches!(stream.security, Security::Tls(_)) {
                warnings.push("tuic requires TLS; enabled default TLS settings".into());
                stream.security = Security::Tls(TlsConfig::default());
            }
            OutboundProtocol::Tuic(TuicConfig {
                address,
                port,
                uuid,
                password,
            })
        }
        "wireguard" => parse_wireguard(obj, &mut stream, &mut warnings)?,
        "socks" => {
            let address = Address::parse_host(required_str(obj, "server")?);
            let port = required_port(obj, "server_port")?;
            if let Some(ver) = opt_str(obj, "version") {
                if ver != "5" {
                    warnings.push(format!("socks version {ver:?} mapped as SOCKS5"));
                }
            }
            let auth = parse_basic_auth(obj)?;
            OutboundProtocol::Socks(SocksConfig {
                address,
                port,
                auth,
                http: false,
            })
        }
        "http" => {
            let address = Address::parse_host(required_str(obj, "server")?);
            let port = required_port(obj, "server_port")?;
            let auth = parse_basic_auth(obj)?;
            if obj.get("path").is_some() || obj.get("headers").is_some() {
                warnings.push("http outbound path/headers are not mapped".into());
            }
            OutboundProtocol::Socks(SocksConfig {
                address,
                port,
                auth,
                http: true,
            })
        }
        "anytls" => {
            let address = Address::parse_host(required_str(obj, "server")?);
            let port = required_port(obj, "server_port")?;
            let password = required_str(obj, "password")?.into();
            for field in [
                "idle_session_check_interval",
                "idle_session_timeout",
                "min_idle_session",
            ] {
                if obj.contains_key(field) {
                    warnings.push(format!("anytls field {field:?} is not mapped"));
                }
            }
            if !matches!(stream.security, Security::Tls(_)) {
                warnings.push("anytls requires TLS; enabled default TLS settings".into());
                stream.security = Security::Tls(TlsConfig::default());
            }
            OutboundProtocol::AnyTls(AnyTlsConfig {
                address,
                port,
                password,
            })
        }
        other => {
            return Err(format!("unsupported sing-box outbound type {other:?}"));
        }
    };

    let outbound = Outbound {
        tag,
        protocol,
        stream,
        mux,
    };
    outbound.validate()?;
    Ok((outbound, warnings))
}

fn parse_wireguard(
    obj: &serde_json::Map<String, Value>,
    stream: &mut StreamSettings,
    warnings: &mut Vec<String>,
) -> Result<OutboundProtocol, String> {
    let address = Address::parse_host(required_str(obj, "server")?);
    let port = required_port(obj, "server_port")?;
    let private_key = decode_key_32(required_str(obj, "private_key")?, "private_key")?;
    let peer_public_key = decode_key_32(required_str(obj, "peer_public_key")?, "peer_public_key")?;
    let preshared_key = match opt_str(obj, "pre_shared_key").filter(|s| !s.is_empty()) {
        Some(psk) => Some(decode_key_32(psk, "pre_shared_key")?),
        None => None,
    };
    let tunnel_address = obj
        .get("local_address")
        .and_then(Value::as_array)
        .and_then(|arr| arr.iter().find_map(Value::as_str))
        .and_then(|s| s.split('/').next())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
        .unwrap_or_else(|| {
            warnings.push("wireguard missing local_address; defaulting to 172.16.0.2".into());
            IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2))
        });
    let reserved = parse_reserved(obj.get("reserved"), warnings);
    if obj.contains_key("mtu") {
        warnings.push("wireguard mtu is not mapped".into());
    }
    if obj.contains_key("peers") {
        warnings.push("wireguard multi-peer array is not mapped; using top-level peer".into());
    }
    if !matches!(stream.security, Security::None) {
        warnings.push("wireguard ignores TLS security settings".into());
        stream.security = Security::None;
    }

    let junk_count = opt_u64(obj, "jc").or_else(|| opt_u64(obj, "junk_count")).unwrap_or(0) as u16;
    let junk_min = opt_u64(obj, "jmin").or_else(|| opt_u64(obj, "junk_min")).unwrap_or(0) as u16;
    let junk_max = opt_u64(obj, "jmax").or_else(|| opt_u64(obj, "junk_max")).unwrap_or(0) as u16;
    let s1 = opt_u64(obj, "s1").unwrap_or(0) as u16;
    let s2 = opt_u64(obj, "s2").unwrap_or(0) as u16;
    let s3 = opt_u64(obj, "s3").unwrap_or(0) as u16;
    let s4 = opt_u64(obj, "s4").unwrap_or(0) as u16;
    let h1 = parse_header_range(obj.get("h1"), 1)?;
    let h2 = parse_header_range(obj.get("h2"), 2)?;
    let h3 = parse_header_range(obj.get("h3"), 3)?;
    let h4 = parse_header_range(obj.get("h4"), 4)?;

    Ok(OutboundProtocol::AmneziaWireguard(AmneziaWireguardConfig {
        address,
        port,
        private_key,
        peer_public_key,
        preshared_key,
        tunnel_address,
        persistent_keepalive: opt_u64(obj, "persistent_keepalive").map(|v| v as u16),
        junk_count,
        junk_min,
        junk_max,
        s1,
        s2,
        s3,
        s4,
        h1,
        h2,
        h3,
        h4,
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

fn parse_tls(value: &Value, warnings: &mut Vec<String>) -> Result<Security, String> {
    let Some(obj) = value.as_object() else {
        return Err("tls must be an object".into());
    };
    if !opt_bool(obj, "enabled") {
        return Ok(Security::None);
    }
    let server_name = opt_str(obj, "server_name")
        .filter(|s| !s.is_empty())
        .map(Arc::from);
    let fingerprint = match obj
        .get("utls")
        .and_then(Value::as_object)
        .filter(|u| opt_bool(u, "enabled"))
        .and_then(|u| opt_str(u, "fingerprint"))
    {
        Some(fp) => match Fingerprint::parse(fp) {
            Some(parsed) => parsed,
            None => {
                warnings.push(format!("unknown uTLS fingerprint {fp:?}; defaulting to chrome"));
                Fingerprint::Chrome
            }
        },
        None => Fingerprint::Chrome,
    };

    if let Some(reality) = obj
        .get("reality")
        .and_then(Value::as_object)
        .filter(|r| opt_bool(r, "enabled"))
    {
        let pubkey_str = required_str(reality, "public_key")?;
        let public_key = decode_key_32(pubkey_str, "tls.reality.public_key")?;
        let short_id = match opt_str(reality, "short_id") {
            Some(sid) => decode_hex(sid)?,
            None => Vec::new(),
        };
        return Ok(Security::Reality(RealityConfig {
            server_name: server_name.unwrap_or_else(|| Arc::from("")),
            public_key,
            short_id,
            fingerprint,
            spider_x: None,
            mldsa65_verify: None,
        }));
    }

    let alpn = obj
        .get("alpn")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(Box::from)
                .collect()
        })
        .unwrap_or_default();
    let allow_insecure = opt_bool(obj, "insecure");
    let ech = obj
        .get("ech")
        .and_then(Value::as_object)
        .filter(|e| opt_bool(e, "enabled"))
        .and_then(|e| {
            let list = e
                .get("config")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join("")
                })
                .unwrap_or_default();
            if list.is_empty() {
                warnings.push("tls.ech enabled without inline config list".into());
                return None;
            }
            match base64::engine::general_purpose::STANDARD.decode(list.trim()) {
                Ok(bytes) => Some(EchConfig {
                    config_list: bytes.into_boxed_slice(),
                    server_name: None,
                    query_name: None,
                }),
                Err(_) => {
                    warnings.push("tls.ech.config is not valid base64".into());
                    None
                }
            }
        });
    if obj.contains_key("certificate") || obj.contains_key("certificate_path") {
        warnings.push("tls custom certificate/path is not mapped".into());
    }
    Ok(Security::Tls(TlsConfig {
        server_name,
        alpn,
        fingerprint,
        allow_insecure,
        ech,
        ..TlsConfig::default()
    }))
}

fn parse_transport(value: &Value, warnings: &mut Vec<String>) -> Result<Transport, String> {
    let Some(obj) = value.as_object() else {
        return Err("transport must be an object".into());
    };
    let kind = required_str(obj, "type")?.to_ascii_lowercase();
    let headers = extract_headers(obj.get("headers"));
    let host = opt_str(obj, "host")
        .or_else(|| {
            obj.get("host")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_str)
        })
        .or_else(|| {
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                .map(|(_, v)| v.as_ref())
        })
        .filter(|s| !s.is_empty())
        .map(Arc::from);
    let path = Arc::from(opt_str(obj, "path").unwrap_or("/"));
    let early_data_len = opt_u64(obj, "max_early_data").unwrap_or(0) as usize;

    match kind.as_str() {
        "ws" => Ok(Transport::WebSocket(WebSocketConfig {
            path,
            host,
            headers,
            early_data_len,
            ..WebSocketConfig::default()
        })),
        "httpupgrade" => Ok(Transport::HttpUpgrade(WebSocketConfig {
            path,
            host,
            headers,
            early_data_len,
            ..WebSocketConfig::default()
        })),
        "grpc" => {
            let service = opt_str(obj, "service_name").unwrap_or("");
            let grpc_path = if service.is_empty() {
                path
            } else {
                Arc::from(format!("/{}/Tun", service.trim_matches('/')))
            };
            Ok(Transport::Grpc(WebSocketConfig {
                path: grpc_path,
                host,
                headers,
                ..WebSocketConfig::default()
            }))
        }
        "http" => {
            warnings.push("sing-box `http` transport mapped to xhttp stream-one".into());
            Ok(Transport::Xhttp(WebSocketConfig {
                path,
                host,
                headers,
                xhttp_mode: XhttpMode::StreamOne,
                xhttp_http_version: XhttpHttpVersion::Http2,
                ..WebSocketConfig::default()
            }))
        }
        "xhttp" => {
            let xhttp_mode = opt_str(obj, "mode")
                .and_then(XhttpMode::parse)
                .unwrap_or(XhttpMode::Auto);
            Ok(Transport::Xhttp(WebSocketConfig {
                path,
                host,
                headers,
                xhttp_mode,
                ..WebSocketConfig::default()
            }))
        }
        other => Err(format!("unsupported sing-box transport type {other:?}")),
    }
}

fn parse_singbox_domain_strategy(s: &str) -> Option<DomainStrategy> {
    Some(match s.trim().to_ascii_lowercase().as_str() {
        "" | "as_is" => DomainStrategy::AsIs,
        "prefer_ipv4" => DomainStrategy::PreferIpv4,
        "prefer_ipv6" => DomainStrategy::PreferIpv6,
        "ipv4_only" => DomainStrategy::UseIpv4,
        "ipv6_only" => DomainStrategy::UseIpv6,
        _ => return None,
    })
}

fn parse_basic_auth(obj: &serde_json::Map<String, Value>) -> Result<Option<SocksCredential>, String> {
    let user = opt_str(obj, "username").filter(|s| !s.is_empty());
    let pass = opt_str(obj, "password").filter(|s| !s.is_empty());
    match (user, pass) {
        (Some(u), Some(p)) => Ok(Some(SocksCredential {
            username: u.into(),
            password: p.into(),
        })),
        (None, None) => Ok(None),
        _ => Err("username and password must both be set when using auth".into()),
    }
}

fn extract_headers(value: Option<&Value>) -> BTreeMap<Box<str>, Box<str>> {
    let mut out = BTreeMap::new();
    let Some(map) = value.and_then(Value::as_object) else {
        return out;
    };
    for (k, v) in map {
        let val = match v {
            Value::String(s) => s.clone(),
            Value::Array(arr) => arr
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", "),
            _ => continue,
        };
        out.insert(k.clone().into_boxed_str(), val.into_boxed_str());
    }
    out
}

fn parse_reserved(value: Option<&Value>, warnings: &mut Vec<String>) -> [u8; 3] {
    let Some(v) = value else {
        return [0; 3];
    };
    match v {
        Value::Array(arr) if arr.len() == 3 => {
            let mut out = [0u8; 3];
            for (i, item) in arr.iter().enumerate() {
                out[i] = item.as_u64().unwrap_or(0).min(255) as u8;
            }
            out
        }
        Value::String(s) => {
            if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(s.trim()) {
                if bytes.len() == 3 {
                    return [bytes[0], bytes[1], bytes[2]];
                }
            }
            warnings.push("wireguard reserved must be 3 bytes or base64(3 bytes)".into());
            [0; 3]
        }
        _ => {
            warnings.push("wireguard reserved ignored (unsupported format)".into());
            [0; 3]
        }
    }
}

fn parse_header_range(value: Option<&Value>, default: u32) -> Result<AmneziaHeaderRange, String> {
    match value {
        None | Some(Value::Null) => Ok(AmneziaHeaderRange {
            min: default,
            max: default,
        }),
        Some(Value::Number(n)) => {
            let v = u32::try_from(n.as_u64().ok_or("header range must be unsigned")?)
                .map_err(|_| "header range exceeds u32")?;
            Ok(AmneziaHeaderRange { min: v, max: v })
        }
        Some(Value::String(s)) => {
            let r = RangeU32::parse(s).ok_or_else(|| format!("invalid header range {s:?}"))?;
            Ok(AmneziaHeaderRange {
                min: r.min,
                max: r.max,
            })
        }
        Some(_) => Err("header range must be an integer or \"min-max\" string".into()),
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
    let bytes: [u8; 32] = decoded
        .try_into()
        .map_err(|_| format!("{field} must decode to exactly 32 bytes"))?;
    Ok(bytes)
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(Vec::new());
    }
    if s.len() % 2 != 0 {
        return Err(format!("short_id hex has odd length: {s:?}"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| format!("invalid hex {s:?}")))
        .collect()
}

fn required_str<'a>(obj: &'a serde_json::Map<String, Value>, key: &str) -> Result<&'a str, String> {
    obj.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| format!("missing or empty string field {key:?}"))
}

fn opt_str<'a>(obj: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key).and_then(Value::as_str)
}

fn opt_bool(obj: &serde_json::Map<String, Value>, key: &str) -> bool {
    obj.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn opt_u64(obj: &serde_json::Map<String, Value>, key: &str) -> Option<u64> {
    obj.get(key).and_then(Value::as_u64)
}

fn required_port(obj: &serde_json::Map<String, Value>, key: &str) -> Result<u16, String> {
    let p = obj
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("missing integer field {key:?}"))?;
    let port = u16::try_from(p).map_err(|_| format!("{key} out of range: {p}"))?;
    if port == 0 {
        return Err(format!("{key} must be 1..=65535"));
    }
    Ok(port)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn key_b64(byte: u8) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([byte; 32])
    }

    #[test]
    fn imports_all_twelve_singbox_outbound_types() {
        let uuid = "00000000-0000-0000-0000-000000000001";
        let key = key_b64(7);
        let doc = json!({
            "outbounds": [
                {
                    "type": "vless", "tag": "vless-1",
                    "server": "vless.example.com", "server_port": 443,
                    "uuid": uuid, "flow": "xtls-rprx-vision",
                    "tls": {
                        "enabled": true, "server_name": "www.example.com",
                        "utls": {"enabled": true, "fingerprint": "chrome"},
                        "reality": {"enabled": true, "public_key": key, "short_id": "0102"}
                    }
                },
                {
                    "type": "vmess", "tag": "vmess-1",
                    "server": "vmess.example.com", "server_port": 443,
                    "uuid": uuid, "security": "aes-128-gcm", "alter_id": 2,
                    "tls": {"enabled": true, "server_name": "vmess.example.com"},
                    "transport": {"type": "ws", "path": "/ws", "headers": {"Host": "cdn.example.com"}}
                },
                {
                    "type": "trojan", "tag": "trojan-1",
                    "server": "trojan.example.com", "server_port": 443,
                    "password": "secret",
                    "tls": {"enabled": true, "server_name": "trojan.example.com"},
                    "transport": {"type": "grpc", "service_name": "svc"}
                },
                {
                    "type": "shadowsocks", "tag": "ss-1",
                    "server": "ss.example.com", "server_port": 8388,
                    "method": "aes-256-gcm", "password": "pw", "plugin": "obfs-local"
                },
                {
                    "type": "hysteria2", "tag": "hy2-1",
                    "server": "hy2.example.com", "server_port": 443,
                    "password": "pw", "up_mbps": 10, "down_mbps": 50,
                    "obfs": {"type": "salamander", "password": "obfs"},
                    "tls": {"enabled": true, "server_name": "hy2.example.com", "alpn": ["h3"]}
                },
                {
                    "type": "tuic", "tag": "tuic-1",
                    "server": "tuic.example.com", "server_port": 8443,
                    "uuid": uuid, "password": "pw", "congestion_control": "bbr",
                    "tls": {"enabled": true, "server_name": "tuic.example.com"}
                },
                {
                    "type": "wireguard", "tag": "wg-1",
                    "server": "192.0.2.5", "server_port": 51820,
                    "private_key": key_b64(1), "peer_public_key": key_b64(2),
                    "local_address": ["172.16.0.2/32"], "reserved": [1, 2, 3],
                    "jc": 4, "jmin": 10, "jmax": 50, "s1": 20, "s2": 30
                },
                {
                    "type": "socks", "tag": "socks-1",
                    "server": "127.0.0.1", "server_port": 1080,
                    "username": "u", "password": "p"
                },
                {
                    "type": "http", "tag": "http-1",
                    "server": "127.0.0.1", "server_port": 8080
                },
                {
                    "type": "anytls", "tag": "anytls-1",
                    "server": "any.example.com", "server_port": 443,
                    "password": "pw", "min_idle_session": 2,
                    "tls": {"enabled": true, "server_name": "any.example.com"}
                },
                {"type": "direct", "tag": "direct-1", "domain_strategy": "prefer_ipv4"},
                {"type": "block", "tag": "block-1"},
                {"type": "selector", "tag": "auto", "outbounds": ["vless-1"]}
            ]
        });
        let output = parse_singbox_outbounds(&doc);
        assert!(output.errors.is_empty(), "errors: {:?}", output.errors);
        assert_eq!(output.outbounds.len(), 12);
        assert!(matches!(output.outbounds[0].protocol, OutboundProtocol::Vless(_)));
        assert!(matches!(output.outbounds[1].protocol, OutboundProtocol::Vmess(_)));
        assert!(matches!(output.outbounds[2].protocol, OutboundProtocol::Trojan(_)));
        assert!(matches!(output.outbounds[3].protocol, OutboundProtocol::Shadowsocks(_)));
        assert!(matches!(output.outbounds[4].protocol, OutboundProtocol::Hysteria2(_)));
        assert!(matches!(output.outbounds[5].protocol, OutboundProtocol::Tuic(_)));
        assert!(matches!(
            output.outbounds[6].protocol,
            OutboundProtocol::AmneziaWireguard(ref wg) if wg.junk_count == 4 && wg.reserved == [1, 2, 3]
        ));
        assert!(matches!(
            output.outbounds[7].protocol,
            OutboundProtocol::Socks(ref s) if !s.http && s.auth.is_some()
        ));
        assert!(matches!(
            output.outbounds[8].protocol,
            OutboundProtocol::Socks(ref s) if s.http
        ));
        assert!(matches!(output.outbounds[9].protocol, OutboundProtocol::AnyTls(_)));
        assert!(matches!(
            output.outbounds[10].protocol,
            OutboundProtocol::Freedom { domain_strategy: DomainStrategy::PreferIpv4 }
        ));
        assert!(matches!(output.outbounds[11].protocol, OutboundProtocol::Blackhole { .. }));
        // Warnings emitted for alter_id, plugin, congestion_control, anytls tuning, selector skip.
        assert!(output.warnings.len() >= 5);
    }

    #[test]
    fn malformed_and_unknown_inputs_never_panic() {
        assert!(parse_singbox_json("{not json").is_err());
        let out = parse_singbox_outbounds(&json!(42));
        assert!(out.outbounds.is_empty());
        assert_eq!(out.errors.len(), 1);

        let out = parse_singbox_outbounds(&json!([
            {"type": "unknown_proto", "server": "x.example.com", "server_port": 443},
            {"type": "vless", "server": "x.example.com", "server_port": 0, "uuid": "bad"},
            "not-an-object",
            {"type": "direct", "tag": "ok"}
        ]));
        assert_eq!(out.outbounds.len(), 1);
        assert_eq!(out.errors.len(), 3);
    }
}

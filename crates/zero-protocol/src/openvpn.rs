//! Clean-room OpenVPN profile parser, VPN Gate CSV parser, and wire packet codec.
//!
//! Pure data/wire layer: parses `.ovpn` client profiles (flagging unsupported
//! `tls-auth` / `tls-crypt` / `tls-crypt-v2` wrapping cleanly), decodes VPN Gate
//! `servers.csv` feeds, and encodes/decodes OpenVPN control, ACK, data, TCP
//! length-prefixed frames, and OCC keepalive ping/reply payloads.

use base64::Engine as _;

/// OpenVPN transport protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OpenVpnProto {
    #[default]
    Udp,
    Tcp,
}

impl OpenVpnProto {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "udp" | "udp4" | "udp6" => Some(Self::Udp),
            "tcp" | "tcp4" | "tcp6" | "tcp-client" | "tcp4-client" | "tcp6-client" => {
                Some(Self::Tcp)
            }
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
        }
    }
}

/// One `remote <host> [port] [proto]` entry from an `.ovpn` profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenVpnRemote {
    pub host: String,
    pub port: u16,
    pub proto: Option<OpenVpnProto>,
}

/// Parsed `.ovpn` client profile.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OpenVpnProfile {
    pub remotes: Vec<OpenVpnRemote>,
    pub proto: OpenVpnProto,
    pub cipher: Option<String>,
    pub data_ciphers: Vec<String>,
    pub auth: Option<String>,
    pub ca_pem: Option<String>,
    pub cert_pem: Option<String>,
    pub key_pem: Option<String>,
    pub tls_auth: Option<String>,
    pub tls_crypt: Option<String>,
    pub tls_crypt_v2: Option<String>,
    pub key_direction: Option<u8>,
    pub auth_user_pass: bool,
    pub compress: Option<String>,
    /// Unsupported directives detected during parsing (e.g. `tls-auth`, `tls-crypt`).
    pub unsupported_directives: Vec<String>,
}

impl OpenVpnProfile {
    /// True if the profile requires `tls-auth`, `tls-crypt`, or `tls-crypt-v2`.
    pub fn has_unsupported_tls_wrap(&self) -> bool {
        self.tls_auth.is_some() || self.tls_crypt.is_some() || self.tls_crypt_v2.is_some()
    }

    /// Return `Err` describing unsupported TLS wrapping directives if present.
    pub fn validate_supported(&self) -> Result<(), String> {
        if self.remotes.is_empty() {
            return Err("OpenVPN profile contains no remote directives".into());
        }
        if !self.unsupported_directives.is_empty() {
            return Err(format!(
                "unsupported OpenVPN directives: {}",
                self.unsupported_directives.join(", ")
            ));
        }
        Ok(())
    }

    /// Effective transport protocol for remote index `idx` (defaults to profile proto).
    pub fn remote_proto(&self, remote: &OpenVpnRemote) -> OpenVpnProto {
        remote.proto.unwrap_or(self.proto)
    }
}

/// Parse an `.ovpn` profile string into an [`OpenVpnProfile`].
pub fn parse_ovpn(content: &str) -> Result<OpenVpnProfile, String> {
    let mut profile = OpenVpnProfile::default();
    let mut active_block: Option<(String, String)> = None;

    for (line_no, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if let Some((tag, mut buf)) = active_block.take() {
            let close_tag = format!("</{tag}>");
            if line.eq_ignore_ascii_case(&close_tag) {
                let block_content = buf.trim().to_string();
                match tag.as_str() {
                    "ca" => profile.ca_pem = Some(block_content),
                    "cert" => profile.cert_pem = Some(block_content),
                    "key" => profile.key_pem = Some(block_content),
                    "tls-auth" => {
                        profile.tls_auth = Some(block_content);
                        push_unique(&mut profile.unsupported_directives, "tls-auth");
                    }
                    "tls-crypt" => {
                        profile.tls_crypt = Some(block_content);
                        push_unique(&mut profile.unsupported_directives, "tls-crypt");
                    }
                    "tls-crypt-v2" => {
                        profile.tls_crypt_v2 = Some(block_content);
                        push_unique(&mut profile.unsupported_directives, "tls-crypt-v2");
                    }
                    _ => {}
                }
            } else {
                buf.push_str(raw_line.trim_end());
                buf.push('\n');
                active_block = Some((tag, buf));
            }
            continue;
        }

        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }

        if line.starts_with('<') && line.ends_with('>') && !line.starts_with("</") {
            let tag = line[1..line.len() - 1].trim().to_ascii_lowercase();
            if tag.is_empty() {
                return Err(format!("empty XML block tag at line {}", line_no + 1));
            }
            active_block = Some((tag, String::new()));
            continue;
        }

        let tokens = tokenize_ovpn_line(line)?;
        if tokens.is_empty() {
            continue;
        }
        let directive = tokens[0].to_ascii_lowercase();
        match directive.as_str() {
            "remote" => {
                if tokens.len() < 2 {
                    return Err(format!("remote directive missing host at line {}", line_no + 1));
                }
                let host = tokens[1].clone();
                let port = if let Some(p) = tokens.get(2) {
                    let parsed = p
                        .parse::<u16>()
                        .map_err(|_| format!("invalid remote port '{p}' at line {}", line_no + 1))?;
                    if parsed == 0 {
                        return Err(format!("remote port cannot be 0 at line {}", line_no + 1));
                    }
                    parsed
                } else {
                    1194
                };
                let proto = if let Some(pr) = tokens.get(3) {
                    Some(OpenVpnProto::parse(pr).ok_or_else(|| {
                        format!("invalid remote proto '{pr}' at line {}", line_no + 1)
                    })?)
                } else {
                    None
                };
                profile.remotes.push(OpenVpnRemote { host, port, proto });
            }
            "proto" => {
                let raw_proto = tokens
                    .get(1)
                    .ok_or_else(|| format!("proto directive missing value at line {}", line_no + 1))?;
                profile.proto = OpenVpnProto::parse(raw_proto).ok_or_else(|| {
                    format!("unsupported proto '{raw_proto}' at line {}", line_no + 1)
                })?;
            }
            "cipher" => {
                if let Some(c) = tokens.get(1) {
                    profile.cipher = Some(c.clone());
                }
            }
            "data-ciphers" | "ncp-ciphers" => {
                if let Some(list) = tokens.get(1) {
                    profile.data_ciphers = list
                        .split(':')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect();
                    if profile.cipher.is_none() {
                        profile.cipher = profile.data_ciphers.first().cloned();
                    }
                }
            }
            "auth" => {
                if let Some(a) = tokens.get(1) {
                    profile.auth = Some(a.clone());
                }
            }
            "ca" => {
                if let Some(v) = tokens.get(1) {
                    profile.ca_pem = Some(v.clone());
                }
            }
            "cert" => {
                if let Some(v) = tokens.get(1) {
                    profile.cert_pem = Some(v.clone());
                }
            }
            "key" => {
                if let Some(v) = tokens.get(1) {
                    profile.key_pem = Some(v.clone());
                }
            }
            "tls-auth" => {
                profile.tls_auth = Some(tokens.get(1).cloned().unwrap_or_default());
                if let Some(dir) = tokens.get(2).and_then(|s| s.parse::<u8>().ok()) {
                    profile.key_direction = Some(dir);
                }
                push_unique(&mut profile.unsupported_directives, "tls-auth");
            }
            "tls-crypt" => {
                profile.tls_crypt = Some(tokens.get(1).cloned().unwrap_or_default());
                push_unique(&mut profile.unsupported_directives, "tls-crypt");
            }
            "tls-crypt-v2" => {
                profile.tls_crypt_v2 = Some(tokens.get(1).cloned().unwrap_or_default());
                push_unique(&mut profile.unsupported_directives, "tls-crypt-v2");
            }
            "key-direction" => {
                if let Some(dir) = tokens.get(1).and_then(|s| s.parse::<u8>().ok()) {
                    profile.key_direction = Some(dir);
                }
            }
            "auth-user-pass" => profile.auth_user_pass = true,
            "compress" => profile.compress = tokens.get(1).cloned().or_else(|| Some(String::new())),
            "comp-lzo" => profile.compress = Some("lzo".to_string()),
            _ => {}
        }
    }

    if let Some((tag, _)) = active_block {
        return Err(format!("unclosed inline block <{tag}> in .ovpn profile"));
    }

    Ok(profile)
}

fn push_unique(list: &mut Vec<String>, item: &str) {
    if !list.iter().any(|existing| existing == item) {
        list.push(item.to_string());
    }
}

fn tokenize_ovpn_line(line: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    let mut has_token = false;

    for ch in line.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            has_token = true;
            continue;
        }
        match in_quote {
            Some(_) if ch == '\\' => escaped = true,
            Some(q) if ch == q => in_quote = None,
            Some(_) => {
                cur.push(ch);
                has_token = true;
            }
            None => match ch {
                '"' | '\'' => {
                    in_quote = Some(ch);
                    has_token = true;
                }
                '#' | ';' => break,
                c if c.is_ascii_whitespace() => {
                    if has_token {
                        tokens.push(std::mem::take(&mut cur));
                        has_token = false;
                    }
                }
                c => {
                    cur.push(c);
                    has_token = true;
                }
            },
        }
    }
    if in_quote.is_some() {
        return Err("unterminated quote in .ovpn directive".into());
    }
    if has_token {
        tokens.push(cur);
    }
    Ok(tokens)
}

/// One server row parsed from VPN Gate's `servers.csv`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnGateServer {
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

impl VpnGateServer {
    /// Parse this server's decoded `.ovpn` profile.
    pub fn parse_profile(&self) -> Result<OpenVpnProfile, String> {
        parse_ovpn(&self.ovpn_config)
    }
}

/// Parse VPN Gate `servers.csv` (15-column format with `*vpn_servers` header and trailing `*`).
///
/// Malformed single data rows (e.g., empty IP or corrupted base64 config) are
/// skipped cleanly so one bad entry does not discard the whole feed.
pub fn parse_vpngate_csv(csv: &str) -> Result<Vec<VpnGateServer>, String> {
    let mut header_seen = false;
    let mut servers = Vec::new();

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

        let fields = match parse_csv_row(line) {
            Ok(f) => f,
            Err(_) => continue,
        };
        if fields.len() < 15 {
            continue;
        }
        let ip = fields[1].trim();
        let b64_cfg = fields[14].trim();
        if ip.is_empty() || b64_cfg.is_empty() {
            continue;
        }
        let decoded = match base64::engine::general_purpose::STANDARD.decode(b64_cfg) {
            Ok(bytes) => bytes,
            Err(_) => continue,
        };
        let ovpn_config = match String::from_utf8(decoded) {
            Ok(s) => s,
            Err(_) => continue,
        };

        let ping_ms = {
            let p = fields[3].trim();
            if p.is_empty() || p == "-" {
                None
            } else {
                p.parse::<u32>().ok()
            }
        };

        servers.push(VpnGateServer {
            host_name: fields[0].trim().to_string(),
            ip: ip.to_string(),
            score: fields[2].trim().parse::<u64>().unwrap_or(0),
            ping_ms,
            speed_bps: fields[4].trim().parse::<u64>().unwrap_or(0),
            country_long: fields[5].trim().to_string(),
            country_short: fields[6].trim().to_string(),
            num_vpn_sessions: fields[7].trim().parse::<u32>().unwrap_or(0),
            uptime_ms: fields[8].trim().parse::<u64>().unwrap_or(0),
            total_users: fields[9].trim().parse::<u64>().unwrap_or(0),
            total_traffic_bytes: fields[10].trim().parse::<u64>().unwrap_or(0),
            log_type: fields[11].trim().to_string(),
            operator: fields[12].trim().to_string(),
            message: fields[13].trim().to_string(),
            ovpn_config,
        });
    }

    if !header_seen {
        return Err("missing VPN Gate CSV column header".into());
    }
    Ok(servers)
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

/// Official OpenVPN 16-byte OCC ping/keepalive payload magic.
pub const OPENVPN_PING_MAGIC: [u8; 16] = [
    0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48,
];

/// OpenVPN wire packet opcodes (upper 5 bits of the first packet byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OpenVpnOpcode {
    PControlV1 = 4,
    PAckV1 = 5,
    PDataV1 = 6,
    PControlHardResetClientV2 = 7,
    PControlHardResetServerV2 = 8,
    PDataV2 = 9,
}

impl OpenVpnOpcode {
    pub fn from_u8(opcode: u8) -> Result<Self, String> {
        match opcode {
            4 => Ok(Self::PControlV1),
            5 => Ok(Self::PAckV1),
            6 => Ok(Self::PDataV1),
            7 => Ok(Self::PControlHardResetClientV2),
            8 => Ok(Self::PControlHardResetServerV2),
            9 => Ok(Self::PDataV2),
            other => Err(format!("unsupported OpenVPN opcode {other}")),
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Decoded OpenVPN wire packet (without `tls-auth`/`tls-crypt` HMAC wrap).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenVpnPacket {
    Control {
        opcode: OpenVpnOpcode,
        key_id: u8,
        session_id: [u8; 8],
        ack_message_ids: Vec<u32>,
        remote_session_id: Option<[u8; 8]>,
        message_id: u32,
        payload: Vec<u8>,
    },
    Ack {
        key_id: u8,
        session_id: [u8; 8],
        ack_message_ids: Vec<u32>,
        remote_session_id: [u8; 8],
    },
    DataV1 {
        key_id: u8,
        payload: Vec<u8>,
    },
    DataV2 {
        key_id: u8,
        peer_id: [u8; 3],
        payload: Vec<u8>,
    },
}

impl OpenVpnPacket {
    /// Encode this packet to wire bytes.
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        match self {
            Self::Control {
                opcode,
                key_id,
                session_id,
                ack_message_ids,
                remote_session_id,
                message_id,
                payload,
            } => {
                if !matches!(
                    opcode,
                    OpenVpnOpcode::PControlHardResetClientV2
                        | OpenVpnOpcode::PControlHardResetServerV2
                        | OpenVpnOpcode::PControlV1
                ) {
                    return Err(format!("opcode {:?} is not a control opcode", opcode));
                }
                if *key_id > 7 {
                    return Err("OpenVPN key_id must be in 0..=7".into());
                }
                if ack_message_ids.len() > u8::MAX as usize {
                    return Err("OpenVPN ACK array exceeds 255 entries".into());
                }
                if !ack_message_ids.is_empty() && remote_session_id.is_none() {
                    return Err("OpenVPN control packet with ACKs requires remote_session_id".into());
                }
                let mut out = Vec::with_capacity(
                    1 + 8 + 1 + ack_message_ids.len() * 4 + 8 + 4 + payload.len(),
                );
                out.push((opcode.as_u8() << 3) | (*key_id & 0x07));
                out.extend_from_slice(session_id);
                out.push(ack_message_ids.len() as u8);
                for ack_id in ack_message_ids {
                    out.extend_from_slice(&ack_id.to_be_bytes());
                }
                if let Some(remote_id) = remote_session_id {
                    if !ack_message_ids.is_empty() {
                        out.extend_from_slice(remote_id);
                    }
                }
                out.extend_from_slice(&message_id.to_be_bytes());
                out.extend_from_slice(payload);
                Ok(out)
            }
            Self::Ack {
                key_id,
                session_id,
                ack_message_ids,
                remote_session_id,
            } => {
                if *key_id > 7 {
                    return Err("OpenVPN key_id must be in 0..=7".into());
                }
                if ack_message_ids.len() > u8::MAX as usize {
                    return Err("OpenVPN ACK array exceeds 255 entries".into());
                }
                let mut out = Vec::with_capacity(1 + 8 + 1 + ack_message_ids.len() * 4 + 8);
                out.push((OpenVpnOpcode::PAckV1.as_u8() << 3) | (*key_id & 0x07));
                out.extend_from_slice(session_id);
                out.push(ack_message_ids.len() as u8);
                for ack_id in ack_message_ids {
                    out.extend_from_slice(&ack_id.to_be_bytes());
                }
                if !ack_message_ids.is_empty() {
                    out.extend_from_slice(remote_session_id);
                }
                Ok(out)
            }
            Self::DataV1 { key_id, payload } => {
                if *key_id > 7 {
                    return Err("OpenVPN key_id must be in 0..=7".into());
                }
                let mut out = Vec::with_capacity(1 + payload.len());
                out.push((OpenVpnOpcode::PDataV1.as_u8() << 3) | (*key_id & 0x07));
                out.extend_from_slice(payload);
                Ok(out)
            }
            Self::DataV2 {
                key_id,
                peer_id,
                payload,
            } => {
                if *key_id > 7 {
                    return Err("OpenVPN key_id must be in 0..=7".into());
                }
                let mut out = Vec::with_capacity(4 + payload.len());
                out.push((OpenVpnOpcode::PDataV2.as_u8() << 3) | (*key_id & 0x07));
                out.extend_from_slice(peer_id);
                out.extend_from_slice(payload);
                Ok(out)
            }
        }
    }

    /// Decode a wire packet from `buf`.
    pub fn decode(buf: &[u8]) -> Result<Self, String> {
        if buf.is_empty() {
            return Err("empty OpenVPN packet".into());
        }
        let opcode = OpenVpnOpcode::from_u8(buf[0] >> 3)?;
        let key_id = buf[0] & 0x07;
        match opcode {
            OpenVpnOpcode::PDataV1 => Ok(Self::DataV1 {
                key_id,
                payload: buf[1..].to_vec(),
            }),
            OpenVpnOpcode::PDataV2 => {
                if buf.len() < 4 {
                    return Err("truncated OpenVPN P_DATA_V2 header".into());
                }
                let peer_id = [buf[1], buf[2], buf[3]];
                Ok(Self::DataV2 {
                    key_id,
                    peer_id,
                    payload: buf[4..].to_vec(),
                })
            }
            OpenVpnOpcode::PAckV1 => {
                let (session_id, ack_message_ids, remote_session_id, _) =
                    decode_control_prefix(&buf[1..])?;
                Ok(Self::Ack {
                    key_id,
                    session_id,
                    ack_message_ids,
                    remote_session_id: remote_session_id.unwrap_or([0u8; 8]),
                })
            }
            OpenVpnOpcode::PControlHardResetClientV2
            | OpenVpnOpcode::PControlHardResetServerV2
            | OpenVpnOpcode::PControlV1 => {
                let (session_id, ack_message_ids, remote_session_id, pos) =
                    decode_control_prefix(&buf[1..])?;
                let rest = &buf[1 + pos..];
                if rest.len() < 4 {
                    return Err("truncated OpenVPN message_id".into());
                }
                let message_id = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
                let payload = rest[4..].to_vec();
                Ok(Self::Control {
                    opcode,
                    key_id,
                    session_id,
                    ack_message_ids,
                    remote_session_id,
                    message_id,
                    payload,
                })
            }
        }
    }
}

fn decode_control_prefix(
    data: &[u8],
) -> Result<([u8; 8], Vec<u32>, Option<[u8; 8]>, usize), String> {
    if data.len() < 9 {
        return Err("truncated OpenVPN control session_id/ack_len".into());
    }
    let mut session_id = [0u8; 8];
    session_id.copy_from_slice(&data[..8]);
    let ack_len = data[8] as usize;
    let mut pos = 9usize;
    let ack_bytes = ack_len
        .checked_mul(4)
        .ok_or_else(|| "OpenVPN ACK length overflow".to_string())?;
    if pos + ack_bytes > data.len() {
        return Err("truncated OpenVPN ACK array".into());
    }
    let mut acks = Vec::with_capacity(ack_len);
    for _ in 0..ack_len {
        acks.push(u32::from_be_bytes([
            data[pos],
            data[pos + 1],
            data[pos + 2],
            data[pos + 3],
        ]));
        pos += 4;
    }
    let remote_session_id = if ack_len > 0 {
        if pos + 8 > data.len() {
            return Err("truncated OpenVPN remote_session_id".into());
        }
        let mut rid = [0u8; 8];
        rid.copy_from_slice(&data[pos..pos + 8]);
        pos += 8;
        Some(rid)
    } else {
        None
    };
    Ok((session_id, acks, remote_session_id, pos))
}

/// Prefix a raw OpenVPN wire packet with a 2-byte big-endian length for TCP transport.
pub fn encode_tcp_frame(packet: &[u8]) -> Result<Vec<u8>, String> {
    if packet.is_empty() || packet.len() > u16::MAX as usize {
        return Err(format!("invalid OpenVPN TCP frame length {}", packet.len()));
    }
    let mut framed = Vec::with_capacity(2 + packet.len());
    framed.extend_from_slice(&(packet.len() as u16).to_be_bytes());
    framed.extend_from_slice(packet);
    Ok(framed)
}

/// Attempt to decode one length-prefixed OpenVPN TCP frame from `buf`.
/// Returns `Ok(Some((packet, consumed_bytes)))` or `Ok(None)` when incomplete.
pub fn decode_tcp_frame(buf: &[u8]) -> Result<Option<(Vec<u8>, usize)>, String> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if len == 0 {
        return Err("OpenVPN TCP frame length cannot be 0".into());
    }
    if buf.len() < 2 + len {
        return Ok(None);
    }
    Ok(Some((buf[2..2 + len].to_vec(), 2 + len)))
}

/// Return `true` if `payload` matches the OpenVPN 16-byte OCC keepalive ping magic.
pub fn is_keepalive_ping(payload: &[u8]) -> bool {
    payload == OPENVPN_PING_MAGIC
}

/// Build the 16-byte OpenVPN OCC keepalive ping payload.
pub fn build_keepalive_ping() -> [u8; 16] {
    OPENVPN_PING_MAGIC
}

/// Build a keepalive reply packet (`P_DATA_V2` when `peer_id` is `Some`, else `P_DATA_V1`).
pub fn build_keepalive_reply(key_id: u8, peer_id: Option<[u8; 3]>) -> OpenVpnPacket {
    match peer_id {
        Some(pid) => OpenVpnPacket::DataV2 {
            key_id,
            peer_id: pid,
            payload: OPENVPN_PING_MAGIC.to_vec(),
        },
        None => OpenVpnPacket::DataV1 {
            key_id,
            payload: OPENVPN_PING_MAGIC.to_vec(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_OVPN: &str = r#"
# sample profile
client
dev tun
proto tcp-client
remote vpn1.example.org 443
remote vpn2.example.org 1194 udp
cipher AES-256-GCM
data-ciphers AES-256-GCM:CHACHA20-POLY1305
auth SHA256
auth-user-pass
<ca>
-----BEGIN CERTIFICATE-----
CA_DATA
-----END CERTIFICATE-----
</ca>
<cert>
-----BEGIN CERTIFICATE-----
CERT_DATA
-----END CERTIFICATE-----
</cert>
<key>
-----BEGIN PRIVATE KEY-----
KEY_DATA
-----END PRIVATE KEY-----
</key>
"#;

    #[test]
    fn parses_ovpn_profile_fields_and_blocks() {
        let profile = parse_ovpn(SAMPLE_OVPN).unwrap();
        assert_eq!(profile.proto, OpenVpnProto::Tcp);
        assert_eq!(profile.remotes.len(), 2);
        assert_eq!(profile.remotes[0].host, "vpn1.example.org");
        assert_eq!(profile.remotes[0].port, 443);
        assert_eq!(profile.remote_proto(&profile.remotes[0]), OpenVpnProto::Tcp);
        assert_eq!(profile.remotes[1].proto, Some(OpenVpnProto::Udp));
        assert_eq!(profile.cipher.as_deref(), Some("AES-256-GCM"));
        assert_eq!(profile.data_ciphers, vec!["AES-256-GCM", "CHACHA20-POLY1305"]);
        assert_eq!(profile.auth.as_deref(), Some("SHA256"));
        assert!(profile.auth_user_pass);
        assert!(profile.ca_pem.as_deref().unwrap().contains("CA_DATA"));
        assert!(profile.cert_pem.as_deref().unwrap().contains("CERT_DATA"));
        assert!(profile.key_pem.as_deref().unwrap().contains("KEY_DATA"));
        assert!(!profile.has_unsupported_tls_wrap());
        assert!(profile.validate_supported().is_ok());
    }

    #[test]
    fn detects_unsupported_tls_auth_and_tls_crypt() {
        let ta = format!("{SAMPLE_OVPN}\nkey-direction 1\n<tls-auth>\nSTATIC\n</tls-auth>\n");
        let p = parse_ovpn(&ta).unwrap();
        assert!(p.has_unsupported_tls_wrap());
        assert_eq!(p.key_direction, Some(1));
        assert_eq!(p.unsupported_directives, vec!["tls-auth"]);
        assert!(p.validate_supported().is_err());

        let tc = "remote 1.2.3.4 1194\ntls-crypt ta.key\n";
        let p2 = parse_ovpn(tc).unwrap();
        assert!(p2.has_unsupported_tls_wrap());
        assert_eq!(p2.unsupported_directives, vec!["tls-crypt"]);

        assert!(parse_ovpn("<ca>\nmissing close").is_err());
        assert!(parse_ovpn("remote 1.2.3.4 0").is_err());
    }

    #[test]
    fn parses_vpngate_csv_and_skips_bad_rows() {
        let ovpn_b64 = base64::engine::general_purpose::STANDARD.encode(SAMPLE_OVPN);
        let csv = format!(
            "*vpn_servers\r\n\
#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\r\n\
vpn123,203.0.113.10,950000,42,100000000,\"Japan, East\",JP,12,86400000,500,999999,2weeks,op,\"hi \"\"there\"\"\",{ovpn_b64}\r\n\
badrow,198.51.100.1,10,-,1000,Nowhere,XX,1,1,1,1,2weeks,op,msg,!!!notbase64!!!\r\n\
*\r\n"
        );
        let servers = parse_vpngate_csv(&csv).unwrap();
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].host_name, "vpn123");
        assert_eq!(servers[0].ip, "203.0.113.10");
        assert_eq!(servers[0].ping_ms, Some(42));
        assert_eq!(servers[0].country_long, "Japan, East");
        assert_eq!(servers[0].message, "hi \"there\"");
        assert_eq!(servers[0].parse_profile().unwrap().remotes[0].port, 443);

        assert!(parse_vpngate_csv("not,a,vpngate,csv\n").is_err());
    }

    #[test]
    fn wire_packets_round_trip() {
        let sid = [1, 2, 3, 4, 5, 6, 7, 8];
        let rid = [9, 8, 7, 6, 5, 4, 3, 2];

        let packets = vec![
            OpenVpnPacket::Control {
                opcode: OpenVpnOpcode::PControlHardResetClientV2,
                key_id: 0,
                session_id: sid,
                ack_message_ids: vec![],
                remote_session_id: None,
                message_id: 0,
                payload: vec![],
            },
            OpenVpnPacket::Control {
                opcode: OpenVpnOpcode::PControlHardResetServerV2,
                key_id: 0,
                session_id: rid,
                ack_message_ids: vec![0],
                remote_session_id: Some(sid),
                message_id: 0,
                payload: vec![],
            },
            OpenVpnPacket::Control {
                opcode: OpenVpnOpcode::PControlV1,
                key_id: 3,
                session_id: sid,
                ack_message_ids: vec![0, 1, 2],
                remote_session_id: Some(rid),
                message_id: 4,
                payload: b"\x16\x03\x01hello".to_vec(),
            },
            OpenVpnPacket::Ack {
                key_id: 2,
                session_id: sid,
                ack_message_ids: vec![1, 5],
                remote_session_id: rid,
            },
            OpenVpnPacket::DataV1 {
                key_id: 1,
                payload: vec![0xaa, 0xbb, 0xcc],
            },
            OpenVpnPacket::DataV2 {
                key_id: 5,
                peer_id: [0x00, 0x01, 0x2a],
                payload: vec![0xde, 0xad, 0xbe, 0xef],
            },
        ];

        for pkt in packets {
            let encoded = pkt.encode().unwrap();
            let decoded = OpenVpnPacket::decode(&encoded).unwrap();
            assert_eq!(decoded, pkt);

            let tcp = encode_tcp_frame(&encoded).unwrap();
            assert_eq!(decode_tcp_frame(&tcp[..1]).unwrap(), None);
            assert_eq!(decode_tcp_frame(&tcp[..tcp.len() - 1]).unwrap(), None);
            let (raw, consumed) = decode_tcp_frame(&tcp).unwrap().unwrap();
            assert_eq!(raw, encoded);
            assert_eq!(consumed, tcp.len());
        }

        assert!(OpenVpnPacket::decode(&[]).is_err());
        assert!(OpenVpnPacket::decode(&[1 << 3]).is_err());
        assert!(OpenVpnPacket::decode(&[9 << 3, 1]).is_err());
        assert!(decode_tcp_frame(&[0, 0]).is_err());
    }

    #[test]
    fn keepalive_ping_detection_and_reply() {
        let ping = build_keepalive_ping();
        assert!(is_keepalive_ping(&ping));
        assert!(!is_keepalive_ping(&[0u8; 16]));

        let v1 = build_keepalive_reply(2, None);
        assert_eq!(
            v1,
            OpenVpnPacket::DataV1 {
                key_id: 2,
                payload: OPENVPN_PING_MAGIC.to_vec()
            }
        );
        let v2 = build_keepalive_reply(1, Some([0, 0, 7]));
        assert_eq!(
            v2,
            OpenVpnPacket::DataV2 {
                key_id: 1,
                peer_id: [0, 0, 7],
                payload: OPENVPN_PING_MAGIC.to_vec()
            }
        );
    }
}

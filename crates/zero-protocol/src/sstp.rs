//! Clean-room MS-SSTP wire frame codec, minimal PPP LCP/PAP/IPCP codec, and server list parser.
//!
//! Implements the 4-byte `[MS-SSTP]` framing header (version `0x10`, control
//! bit, 12-bit total packet length), control message types and attributes,
//! minimal PPP LCP/PAP/IPCP negotiation codecs, and `host:port` list parsing.

use std::net::Ipv4Addr;

/// MS-SSTP protocol version byte (`1.0` encoded as major=1, minor=0).
pub const SSTP_VERSION: u8 = 0x10;
/// Maximum MS-SSTP packet length (12-bit length field per `[MS-SSTP]` §2.2.1).
pub const SSTP_MAX_PACKET_LEN: usize = 0x0FFF;
/// Encapsulated protocol ID for PPP inside `CALL_CONNECT_REQUEST`.
pub const SSTP_ENCAPSULATED_PROTO_PPP: u16 = 0x0001;

/// MS-SSTP control message types (`[MS-SSTP]` §2.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum SstpMessageType {
    CallConnectRequest = 0x0001,
    CallConnectAck = 0x0002,
    CallConnectNak = 0x0003,
    CallConnected = 0x0004,
    CallAbort = 0x0005,
    CallDisconnect = 0x0006,
    CallDisconnectAck = 0x0007,
    EchoRequest = 0x0008,
    EchoResponse = 0x0009,
}

impl SstpMessageType {
    pub fn from_u16(raw: u16) -> Result<Self, String> {
        match raw {
            0x0001 => Ok(Self::CallConnectRequest),
            0x0002 => Ok(Self::CallConnectAck),
            0x0003 => Ok(Self::CallConnectNak),
            0x0004 => Ok(Self::CallConnected),
            0x0005 => Ok(Self::CallAbort),
            0x0006 => Ok(Self::CallDisconnect),
            0x0007 => Ok(Self::CallDisconnectAck),
            0x0008 => Ok(Self::EchoRequest),
            0x0009 => Ok(Self::EchoResponse),
            other => Err(format!("unknown SSTP message type 0x{other:04x}")),
        }
    }

    pub fn as_u16(self) -> u16 {
        self as u16
    }
}

/// Well-known MS-SSTP attribute identifiers.
pub const SSTP_ATTR_ENCAPSULATED_PROTOCOL_ID: u8 = 0x01;
pub const SSTP_ATTR_STATUS_INFO: u8 = 0x02;
pub const SSTP_ATTR_CRYPTO_BINDING: u8 = 0x03;
pub const SSTP_ATTR_CRYPTO_BINDING_REQ: u8 = 0x04;

/// One TLV attribute carried inside an MS-SSTP control packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SstpAttribute {
    pub id: u8,
    pub data: Vec<u8>,
}

/// An MS-SSTP wire packet (either a control frame or an encapsulated data frame).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SstpPacket {
    Control {
        message_type: SstpMessageType,
        attributes: Vec<SstpAttribute>,
    },
    Data(Vec<u8>),
}

impl SstpPacket {
    /// Build a `CALL_CONNECT_REQUEST` requesting PPP encapsulation.
    pub fn call_connect_request_ppp() -> Self {
        Self::Control {
            message_type: SstpMessageType::CallConnectRequest,
            attributes: vec![SstpAttribute {
                id: SSTP_ATTR_ENCAPSULATED_PROTOCOL_ID,
                data: SSTP_ENCAPSULATED_PROTO_PPP.to_be_bytes().to_vec(),
            }],
        }
    }

    pub fn echo_request() -> Self {
        Self::Control {
            message_type: SstpMessageType::EchoRequest,
            attributes: Vec::new(),
        }
    }

    pub fn echo_response() -> Self {
        Self::Control {
            message_type: SstpMessageType::EchoResponse,
            attributes: Vec::new(),
        }
    }

    pub fn call_disconnect() -> Self {
        Self::Control {
            message_type: SstpMessageType::CallDisconnect,
            attributes: Vec::new(),
        }
    }

    pub fn call_disconnect_ack() -> Self {
        Self::Control {
            message_type: SstpMessageType::CallDisconnectAck,
            attributes: Vec::new(),
        }
    }

    /// Encode this packet with its 4-byte `[MS-SSTP]` header.
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        match self {
            Self::Control {
                message_type,
                attributes,
            } => {
                if attributes.len() > u16::MAX as usize {
                    return Err("too many SSTP attributes".into());
                }
                let mut body = Vec::with_capacity(4 + attributes.len() * 8);
                body.extend_from_slice(&message_type.as_u16().to_be_bytes());
                body.extend_from_slice(&(attributes.len() as u16).to_be_bytes());
                for attr in attributes {
                    let attr_len = 4usize + attr.data.len();
                    if attr_len > SSTP_MAX_PACKET_LEN {
                        return Err(format!("SSTP attribute length {attr_len} exceeds 12-bit max"));
                    }
                    body.push(0x00); // reserved
                    body.push(attr.id);
                    body.extend_from_slice(&(attr_len as u16).to_be_bytes());
                    body.extend_from_slice(&attr.data);
                }
                let total = 4usize + body.len();
                if total > SSTP_MAX_PACKET_LEN {
                    return Err(format!("SSTP control packet length {total} exceeds 4095"));
                }
                let mut out = Vec::with_capacity(total);
                out.push(SSTP_VERSION);
                out.push(0x01); // C=1 (control packet)
                out.extend_from_slice(&(total as u16).to_be_bytes());
                out.extend_from_slice(&body);
                Ok(out)
            }
            Self::Data(payload) => {
                let total = 4usize + payload.len();
                if total > SSTP_MAX_PACKET_LEN {
                    return Err(format!("SSTP data packet length {total} exceeds 4095"));
                }
                let mut out = Vec::with_capacity(total);
                out.push(SSTP_VERSION);
                out.push(0x00); // C=0 (data packet)
                out.extend_from_slice(&(total as u16).to_be_bytes());
                out.extend_from_slice(payload);
                Ok(out)
            }
        }
    }

    /// Decode a single complete MS-SSTP packet from `buf`.
    pub fn decode(buf: &[u8]) -> Result<Self, String> {
        if buf.len() < 4 {
            return Err("SSTP packet shorter than 4-byte header".into());
        }
        if buf[0] != SSTP_VERSION {
            return Err(format!("unsupported SSTP version 0x{:02x}", buf[0]));
        }
        let flags = buf[1];
        if flags & 0xFE != 0 {
            return Err(format!("non-zero reserved bits in SSTP flags 0x{flags:02x}"));
        }
        let is_control = (flags & 0x01) != 0;
        let len_word = u16::from_be_bytes([buf[2], buf[3]]);
        if len_word & 0xF000 != 0 {
            return Err("non-zero reserved bits in SSTP length field".into());
        }
        let total = len_word as usize;
        if total < 4 || total > buf.len() {
            return Err(format!(
                "invalid SSTP packet length {total} for buffer size {}",
                buf.len()
            ));
        }
        let body = &buf[4..total];
        if !is_control {
            return Ok(Self::Data(body.to_vec()));
        }
        if body.len() < 4 {
            return Err("truncated SSTP control header".into());
        }
        let message_type = SstpMessageType::from_u16(u16::from_be_bytes([body[0], body[1]]))?;
        let num_attrs = u16::from_be_bytes([body[2], body[3]]) as usize;
        let mut pos = 4usize;
        let mut attributes = Vec::with_capacity(num_attrs);
        for _ in 0..num_attrs {
            if pos + 4 > body.len() {
                return Err("truncated SSTP attribute header".into());
            }
            let attr_id = body[pos + 1];
            let attr_len_word = u16::from_be_bytes([body[pos + 2], body[pos + 3]]);
            if attr_len_word & 0xF000 != 0 {
                return Err("non-zero reserved bits in SSTP attribute length".into());
            }
            let attr_len = attr_len_word as usize;
            if attr_len < 4 || pos + attr_len > body.len() {
                return Err("invalid SSTP attribute length".into());
            }
            let data = body[pos + 4..pos + attr_len].to_vec();
            pos += attr_len;
            attributes.push(SstpAttribute { id: attr_id, data });
        }
        Ok(Self::Control {
            message_type,
            attributes,
        })
    }

    /// Decode one SSTP packet from a streaming buffer, returning `Ok(None)` when incomplete.
    pub fn decode_stream_frame(buf: &[u8]) -> Result<Option<(Self, usize)>, String> {
        if buf.len() < 4 {
            return Ok(None);
        }
        if buf[0] != SSTP_VERSION {
            return Err(format!("unsupported SSTP version 0x{:02x}", buf[0]));
        }
        let len_word = u16::from_be_bytes([buf[2], buf[3]]);
        if len_word & 0xF000 != 0 {
            return Err("non-zero reserved bits in SSTP length field".into());
        }
        let total = len_word as usize;
        if total < 4 {
            return Err(format!("invalid SSTP packet length {total}"));
        }
        if buf.len() < total {
            return Ok(None);
        }
        let pkt = Self::decode(&buf[..total])?;
        Ok(Some((pkt, total)))
    }
}

// ---------------------------------------------------------------------------
// Minimal PPP framing + LCP / PAP / IPCP codecs
// ---------------------------------------------------------------------------

pub const PPP_PROTO_IP: u16 = 0x0021;
pub const PPP_PROTO_IPCP: u16 = 0x8021;
pub const PPP_PROTO_LCP: u16 = 0xC021;
pub const PPP_PROTO_PAP: u16 = 0xC023;

/// PPP frame carried inside an SSTP data packet (with or without `0xFF 0x03` header).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PppFrame {
    pub protocol: u16,
    pub payload: Vec<u8>,
    pub address_control_header: bool,
}

impl PppFrame {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            (if self.address_control_header { 2 } else { 0 }) + 2 + self.payload.len(),
        );
        if self.address_control_header {
            out.extend_from_slice(&[0xFF, 0x03]);
        }
        out.extend_from_slice(&self.protocol.to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn decode(buf: &[u8]) -> Result<Self, String> {
        let (address_control_header, rest) = if buf.len() >= 2 && buf[0] == 0xFF && buf[1] == 0x03 {
            (true, &buf[2..])
        } else {
            (false, buf)
        };
        if rest.len() < 2 {
            return Err("PPP frame shorter than 2-byte protocol ID".into());
        }
        let protocol = u16::from_be_bytes([rest[0], rest[1]]);
        Ok(Self {
            protocol,
            payload: rest[2..].to_vec(),
            address_control_header,
        })
    }
}

/// Control packet format shared by LCP, PAP, and IPCP (`code`, `identifier`, `length`, `data`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PppControlPacket {
    pub code: u8,
    pub identifier: u8,
    pub data: Vec<u8>,
}

impl PppControlPacket {
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let total = 4usize + self.data.len();
        if total > u16::MAX as usize {
            return Err("PPP control packet exceeds 65535 bytes".into());
        }
        let mut out = Vec::with_capacity(total);
        out.push(self.code);
        out.push(self.identifier);
        out.extend_from_slice(&(total as u16).to_be_bytes());
        out.extend_from_slice(&self.data);
        Ok(out)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, String> {
        if buf.len() < 4 {
            return Err("PPP control packet shorter than 4 bytes".into());
        }
        let total = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        if total < 4 || total > buf.len() {
            return Err(format!(
                "invalid PPP control length {total} for buffer size {}",
                buf.len()
            ));
        }
        Ok(Self {
            code: buf[0],
            identifier: buf[1],
            data: buf[4..total].to_vec(),
        })
    }
}

/// One TLV option inside LCP or IPCP configuration packets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PppOption {
    pub kind: u8,
    pub value: Vec<u8>,
}

pub fn encode_ppp_options(options: &[PppOption]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for opt in options {
        let len = 2usize + opt.value.len();
        if len > u8::MAX as usize {
            return Err(format!("PPP option {} exceeds 255 bytes", opt.kind));
        }
        out.push(opt.kind);
        out.push(len as u8);
        out.extend_from_slice(&opt.value);
    }
    Ok(out)
}

pub fn decode_ppp_options(data: &[u8]) -> Result<Vec<PppOption>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        if pos + 2 > data.len() {
            return Err("truncated PPP option header".into());
        }
        let kind = data[pos];
        let len = data[pos + 1] as usize;
        if len < 2 || pos + len > data.len() {
            return Err(format!("invalid PPP option length {len}"));
        }
        out.push(PppOption {
            kind,
            value: data[pos + 2..pos + len].to_vec(),
        });
        pos += len;
    }
    Ok(out)
}

// LCP helpers
pub const PPP_CODE_CONFIG_REQUEST: u8 = 1;
pub const PPP_CODE_CONFIG_ACK: u8 = 2;
pub const PPP_CODE_CONFIG_NAK: u8 = 3;
pub const PPP_CODE_CONFIG_REJECT: u8 = 4;
pub const PPP_CODE_TERM_REQUEST: u8 = 5;
pub const PPP_CODE_TERM_ACK: u8 = 6;
pub const PPP_CODE_ECHO_REQUEST: u8 = 9;
pub const PPP_CODE_ECHO_REPLY: u8 = 10;

pub const LCP_OPT_MRU: u8 = 1;
pub const LCP_OPT_MAGIC_NUMBER: u8 = 5;

pub fn build_lcp_config_request(id: u8, mru: u16, magic: Option<u32>) -> PppFrame {
    let mut opts = vec![PppOption {
        kind: LCP_OPT_MRU,
        value: mru.to_be_bytes().to_vec(),
    }];
    if let Some(m) = magic {
        opts.push(PppOption {
            kind: LCP_OPT_MAGIC_NUMBER,
            value: m.to_be_bytes().to_vec(),
        });
    }
    let ctrl = PppControlPacket {
        code: PPP_CODE_CONFIG_REQUEST,
        identifier: id,
        data: encode_ppp_options(&opts).unwrap_or_default(),
    };
    PppFrame {
        protocol: PPP_PROTO_LCP,
        payload: ctrl.encode().unwrap_or_default(),
        address_control_header: true,
    }
}

pub fn build_lcp_echo_reply(id: u8, magic: u32) -> PppFrame {
    let ctrl = PppControlPacket {
        code: PPP_CODE_ECHO_REPLY,
        identifier: id,
        data: magic.to_be_bytes().to_vec(),
    };
    PppFrame {
        protocol: PPP_PROTO_LCP,
        payload: ctrl.encode().unwrap_or_default(),
        address_control_header: true,
    }
}

// PAP helpers
pub const PAP_CODE_AUTH_REQUEST: u8 = 1;
pub const PAP_CODE_AUTH_ACK: u8 = 2;
pub const PAP_CODE_AUTH_NAK: u8 = 3;

pub fn build_pap_auth_request(id: u8, peer_id: &str, password: &str) -> Result<PppFrame, String> {
    if peer_id.len() > u8::MAX as usize || password.len() > u8::MAX as usize {
        return Err("PAP credentials exceed 255-byte field limit".into());
    }
    let mut data = Vec::with_capacity(2 + peer_id.len() + password.len());
    data.push(peer_id.len() as u8);
    data.extend_from_slice(peer_id.as_bytes());
    data.push(password.len() as u8);
    data.extend_from_slice(password.as_bytes());
    let ctrl = PppControlPacket {
        code: PAP_CODE_AUTH_REQUEST,
        identifier: id,
        data,
    };
    Ok(PppFrame {
        protocol: PPP_PROTO_PAP,
        payload: ctrl.encode()?,
        address_control_header: true,
    })
}

pub fn parse_pap_auth_reply(pkt: &PppControlPacket) -> Result<(bool, String), String> {
    let ok = match pkt.code {
        PAP_CODE_AUTH_ACK => true,
        PAP_CODE_AUTH_NAK => false,
        other => return Err(format!("unexpected PAP reply code {other}")),
    };
    if pkt.data.is_empty() {
        return Ok((ok, String::new()));
    }
    let msg_len = pkt.data[0] as usize;
    if 1 + msg_len > pkt.data.len() {
        return Err("truncated PAP reply message".into());
    }
    let msg = String::from_utf8_lossy(&pkt.data[1..1 + msg_len]).into_owned();
    Ok((ok, msg))
}

// IPCP helpers
pub const IPCP_OPT_IP_ADDRESS: u8 = 3;
pub const IPCP_OPT_PRIMARY_DNS: u8 = 129;
pub const IPCP_OPT_SECONDARY_DNS: u8 = 131;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IpcpAddresses {
    pub ip: Option<Ipv4Addr>,
    pub primary_dns: Option<Ipv4Addr>,
    pub secondary_dns: Option<Ipv4Addr>,
}

pub fn build_ipcp_config_request(
    id: u8,
    ip: Ipv4Addr,
    primary_dns: Option<Ipv4Addr>,
    secondary_dns: Option<Ipv4Addr>,
) -> PppFrame {
    let mut opts = vec![PppOption {
        kind: IPCP_OPT_IP_ADDRESS,
        value: ip.octets().to_vec(),
    }];
    if let Some(d1) = primary_dns {
        opts.push(PppOption {
            kind: IPCP_OPT_PRIMARY_DNS,
            value: d1.octets().to_vec(),
        });
    }
    if let Some(d2) = secondary_dns {
        opts.push(PppOption {
            kind: IPCP_OPT_SECONDARY_DNS,
            value: d2.octets().to_vec(),
        });
    }
    let ctrl = PppControlPacket {
        code: PPP_CODE_CONFIG_REQUEST,
        identifier: id,
        data: encode_ppp_options(&opts).unwrap_or_default(),
    };
    PppFrame {
        protocol: PPP_PROTO_IPCP,
        payload: ctrl.encode().unwrap_or_default(),
        address_control_header: true,
    }
}

pub fn parse_ipcp_addresses(options: &[PppOption]) -> IpcpAddresses {
    let mut out = IpcpAddresses::default();
    for opt in options {
        if opt.value.len() != 4 {
            continue;
        }
        let addr = Ipv4Addr::new(opt.value[0], opt.value[1], opt.value[2], opt.value[3]);
        match opt.kind {
            IPCP_OPT_IP_ADDRESS => out.ip = Some(addr),
            IPCP_OPT_PRIMARY_DNS => out.primary_dns = Some(addr),
            IPCP_OPT_SECONDARY_DNS => out.secondary_dns = Some(addr),
            _ => {}
        }
    }
    out
}

// ---------------------------------------------------------------------------
// `host:port` server list parser
// ---------------------------------------------------------------------------

/// One SSTP server endpoint parsed from a `host:port` list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SstpServer {
    pub host: String,
    pub port: u16,
}

impl std::fmt::Display for SstpServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

/// Parse one `host:port` (or `[ipv6]:port`) SSTP server entry.
pub fn parse_server_entry(entry: &str) -> Result<SstpServer, String> {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return Err("empty SSTP server entry".into());
    }
    let (host, port_str) = if let Some(after_open) = trimmed.strip_prefix('[') {
        let (v6, tail) = after_open
            .split_once(']')
            .ok_or_else(|| format!("unterminated IPv6 address in '{trimmed}'"))?;
        if v6.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(format!("invalid IPv6 host '{v6}'"));
        }
        let p = tail
            .strip_prefix(':')
            .ok_or_else(|| format!("missing :port in '{trimmed}'"))?;
        (v6.to_string(), p)
    } else {
        let (h, p) = trimmed
            .rsplit_once(':')
            .ok_or_else(|| format!("SSTP server entry '{trimmed}' must be host:port"))?;
        if h.contains(':') {
            return Err(format!("IPv6 host in '{trimmed}' must be bracketed"));
        }
        (h.to_string(), p)
    };
    if host.is_empty() || host.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(format!("invalid SSTP host '{host}'"));
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|_| format!("invalid SSTP port '{port_str}'"))?;
    if port == 0 {
        return Err("SSTP port cannot be 0".into());
    }
    Ok(SstpServer { host, port })
}

/// Parse a newline-, comma-, or semicolon-separated list of `host:port` SSTP servers.
pub fn parse_server_list(input: &str) -> Result<Vec<SstpServer>, String> {
    let mut servers = Vec::new();
    for line in input.lines() {
        let without_comment = line.split('#').next().unwrap_or(line);
        for token in without_comment.split([',', ';']) {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            servers.push(parse_server_entry(trimmed)?);
        }
    }
    Ok(servers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sstp_control_and_data_packets_round_trip() {
        let all_types = [
            SstpMessageType::CallConnectRequest,
            SstpMessageType::CallConnectAck,
            SstpMessageType::CallConnectNak,
            SstpMessageType::CallConnected,
            SstpMessageType::CallAbort,
            SstpMessageType::CallDisconnect,
            SstpMessageType::CallDisconnectAck,
            SstpMessageType::EchoRequest,
            SstpMessageType::EchoResponse,
        ];
        for msg_type in all_types {
            let pkt = SstpPacket::Control {
                message_type: msg_type,
                attributes: vec![SstpAttribute {
                    id: SSTP_ATTR_ENCAPSULATED_PROTOCOL_ID,
                    data: SSTP_ENCAPSULATED_PROTO_PPP.to_be_bytes().to_vec(),
                }],
            };
            let wire = pkt.encode().unwrap();
            assert_eq!(wire[0], SSTP_VERSION);
            assert_eq!(wire[1], 0x01);
            assert_eq!(SstpPacket::decode(&wire).unwrap(), pkt);

            assert!(SstpPacket::decode_stream_frame(&wire[..wire.len() - 1])
                .unwrap()
                .is_none());
            let (stream_pkt, used) = SstpPacket::decode_stream_frame(&wire).unwrap().unwrap();
            assert_eq!(stream_pkt, pkt);
            assert_eq!(used, wire.len());
        }

        let data_pkt = SstpPacket::Data(vec![0xFF, 0x03, 0xC0, 0x21, 0x01, 0x02]);
        let wire = data_pkt.encode().unwrap();
        assert_eq!(wire[1], 0x00);
        assert_eq!(SstpPacket::decode(&wire).unwrap(), data_pkt);

        assert!(SstpPacket::decode(&[0x10, 0x00]).is_err());
        assert!(SstpPacket::decode(&[0x11, 0x00, 0x00, 0x04]).is_err());
        assert!(SstpPacket::decode(&[0x10, 0x02, 0x00, 0x04]).is_err());
        assert!(SstpPacket::decode(&[0x10, 0x00, 0x10, 0x04]).is_err());
        assert!(SstpPacket::Data(vec![0u8; SSTP_MAX_PACKET_LEN]).encode().is_err());
    }

    #[test]
    fn ppp_lcp_pap_ipcp_round_trip() {
        let lcp = build_lcp_config_request(7, 1400, Some(0x11223344));
        let lcp_dec = PppFrame::decode(&lcp.encode()).unwrap();
        assert_eq!(lcp_dec.protocol, PPP_PROTO_LCP);
        let lcp_ctrl = PppControlPacket::decode(&lcp_dec.payload).unwrap();
        assert_eq!(lcp_ctrl.code, PPP_CODE_CONFIG_REQUEST);
        assert_eq!(lcp_ctrl.identifier, 7);
        let opts = decode_ppp_options(&lcp_ctrl.data).unwrap();
        assert_eq!(opts.len(), 2);
        assert_eq!(opts[0].value, 1400u16.to_be_bytes());
        assert_eq!(opts[1].value, 0x11223344u32.to_be_bytes());

        let echo = build_lcp_echo_reply(9, 0xAABBCCDD);
        let echo_ctrl = PppControlPacket::decode(&PppFrame::decode(&echo.encode()).unwrap().payload).unwrap();
        assert_eq!(echo_ctrl.code, PPP_CODE_ECHO_REPLY);

        let pap = build_pap_auth_request(1, "vpn", "vpn").unwrap();
        let pap_ctrl = PppControlPacket::decode(&PppFrame::decode(&pap.encode()).unwrap().payload).unwrap();
        assert_eq!(pap_ctrl.code, PAP_CODE_AUTH_REQUEST);
        assert_eq!(pap_ctrl.data, vec![3, b'v', b'p', b'n', 3, b'v', b'p', b'n']);

        let ack = PppControlPacket {
            code: PAP_CODE_AUTH_ACK,
            identifier: 1,
            data: vec![2, b'o', b'k'],
        };
        assert_eq!(parse_pap_auth_reply(&ack).unwrap(), (true, "ok".into()));

        let ipcp = build_ipcp_config_request(
            3,
            Ipv4Addr::new(10, 0, 0, 2),
            Some(Ipv4Addr::new(1, 1, 1, 1)),
            Some(Ipv4Addr::new(8, 8, 8, 8)),
        );
        let ipcp_ctrl = PppControlPacket::decode(&PppFrame::decode(&ipcp.encode()).unwrap().payload).unwrap();
        let addrs = parse_ipcp_addresses(&decode_ppp_options(&ipcp_ctrl.data).unwrap());
        assert_eq!(addrs.ip, Some(Ipv4Addr::new(10, 0, 0, 2)));
        assert_eq!(addrs.primary_dns, Some(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(addrs.secondary_dns, Some(Ipv4Addr::new(8, 8, 8, 8)));

        // Without address/control header (0xFF 0x03).
        let bare = PppFrame::decode(&[0x00, 0x21, 0x45, 0x00]).unwrap();
        assert!(!bare.address_control_header);
        assert_eq!(bare.protocol, PPP_PROTO_IP);
        assert_eq!(bare.payload, vec![0x45, 0x00]);
    }

    #[test]
    fn parses_sstp_server_lists() {
        let input = "\
# Public list
vpn1.example.org:443, 198.51.100.5:8443; [2001:db8::1]:443
vpn2.example.org:995 # alt port
";
        let list = parse_server_list(input).unwrap();
        assert_eq!(list.len(), 4);
        assert_eq!(list[0].to_string(), "vpn1.example.org:443");
        assert_eq!(list[1].to_string(), "198.51.100.5:8443");
        assert_eq!(list[2].to_string(), "[2001:db8::1]:443");
        assert_eq!(list[3].to_string(), "vpn2.example.org:995");

        assert!(parse_server_entry("no-port.example").is_err());
        assert!(parse_server_entry("vpn.example:0").is_err());
        assert!(parse_server_entry(":443").is_err());
        assert!(parse_server_entry("2001:db8::1:443").is_err());
        assert!(parse_server_entry("[2001:db8::1]").is_err());
    }
}

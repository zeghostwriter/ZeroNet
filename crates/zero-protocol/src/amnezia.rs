//! AmneziaWG 2.x packet obfuscation.
//!
//! This module owns the wire transformation around a normal WireGuard packet:
//! bounded junk datagrams before a handshake, an S-prefix before each packet
//! type, and H-magic values replacing WireGuard's four-byte little-endian
//! type. The cryptographic WireGuard engine remains a separate carrier
//! boundary; this layer never treats random junk as an authenticated packet.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use boringtun::noise::{Tunn, TunnResult};
use rand::{Rng, SeedableRng};
use tokio::net::UdpSocket;
use tokio::time::timeout;

const HANDSHAKE_INIT: u32 = 1;
const HANDSHAKE_RESPONSE: u32 = 2;
const COOKIE_REPLY: u32 = 3;
const TRANSPORT_DATA: u32 = 4;
const MAX_JUNK_COUNT: u16 = 64;
const MAX_PADDING: u16 = 4096;
const MAX_CPS_OPS: usize = 64;
const MAX_CPS_PACKET_LEN: usize = 4096;

/// One compiled instruction of an AmneziaWG 2.0 Custom Protocol Signature (CPS)
/// template (`I1`–`I5`).
///
/// Supported tags match the AmneziaWG 2.0 specification:
/// - `<b 0xHEX>` literal hex bytes
/// - `<r N>` `N` cryptographically random bytes
/// - `<rc N>` `N` random ASCII letters/digits
/// - `<rd N>` `N` random ASCII digits
/// - `<t>` 4-byte Unix timestamp (big-endian)
/// - `<c>` 4-byte monotonic packet counter (big-endian)
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CpsOp {
    Bytes(Vec<u8>),
    RandomBytes(usize),
    RandomChars(usize),
    RandomDigits(usize),
    Timestamp,
    Counter,
}

/// One compiled CPS signature datagram template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpsTemplate {
    ops: Vec<CpsOp>,
    byte_len: usize,
}

impl CpsTemplate {
    /// Parse an AmneziaWG 2.0 CPS tag string (e.g. `<b 0xc00000000108><r 16><t><c>`).
    pub fn parse(spec: &str) -> Result<Self, String> {
        let mut ops = Vec::new();
        let mut total = 0usize;
        let bytes = spec.as_bytes();
        let mut idx = 0usize;

        while idx < bytes.len() {
            while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
                idx += 1;
            }
            if idx >= bytes.len() {
                break;
            }
            if bytes[idx] != b'<' {
                return Err(format!(
                    "AmneziaWG CPS expects '<tag>' at byte {idx}, found '{}'",
                    bytes[idx] as char
                ));
            }
            let start = idx + 1;
            let Some(rel_end) = bytes[start..].iter().position(|b| *b == b'>') else {
                return Err("AmneziaWG CPS has an unclosed '<' tag".into());
            };
            let end = start + rel_end;
            let body = spec[start..end].trim();
            idx = end + 1;

            if ops.len() >= MAX_CPS_OPS {
                return Err(format!("AmneziaWG CPS exceeds {MAX_CPS_OPS} tags"));
            }

            let op = match body {
                "t" | "T" => {
                    total += 4;
                    CpsOp::Timestamp
                }
                "c" | "C" => {
                    total += 4;
                    CpsOp::Counter
                }
                _ => {
                    let mut parts = body.split_whitespace();
                    let tag = parts.next().unwrap_or("");
                    let arg = parts
                        .next()
                        .ok_or_else(|| format!("AmneziaWG CPS tag '<{tag}>' is missing its argument"))?;
                    if parts.next().is_some() {
                        return Err(format!("AmneziaWG CPS tag '<{body}>' has extra tokens"));
                    }
                    match tag {
                        "b" | "B" => {
                            let hex = arg
                                .strip_prefix("0x")
                                .or_else(|| arg.strip_prefix("0X"))
                                .unwrap_or(arg);
                            if hex.is_empty() || !hex.len().is_multiple_of(2) {
                                return Err(format!("AmneziaWG CPS hex literal '{arg}' must have an even non-empty length"));
                            }
                            let mut decoded = Vec::with_capacity(hex.len() / 2);
                            for pair in hex.as_bytes().chunks_exact(2) {
                                let pair_str = std::str::from_utf8(pair)
                                    .map_err(|_| "AmneziaWG CPS hex literal is not UTF-8".to_string())?;
                                let byte = u8::from_str_radix(pair_str, 16)
                                    .map_err(|_| format!("AmneziaWG CPS invalid hex byte '{pair_str}'"))?;
                                decoded.push(byte);
                            }
                            total = total.saturating_add(decoded.len());
                            CpsOp::Bytes(decoded)
                        }
                        "r" | "R" => {
                            let n: usize = arg
                                .parse()
                                .map_err(|_| format!("AmneziaWG CPS '<r {arg}>' length is invalid"))?;
                            total = total.saturating_add(n);
                            CpsOp::RandomBytes(n)
                        }
                        "rc" | "RC" => {
                            let n: usize = arg
                                .parse()
                                .map_err(|_| format!("AmneziaWG CPS '<rc {arg}>' length is invalid"))?;
                            total = total.saturating_add(n);
                            CpsOp::RandomChars(n)
                        }
                        "rd" | "RD" => {
                            let n: usize = arg
                                .parse()
                                .map_err(|_| format!("AmneziaWG CPS '<rd {arg}>' length is invalid"))?;
                            total = total.saturating_add(n);
                            CpsOp::RandomDigits(n)
                        }
                        other => return Err(format!("unknown AmneziaWG CPS tag '<{other}>'")),
                    }
                }
            };
            if total > MAX_CPS_PACKET_LEN {
                return Err(format!(
                    "AmneziaWG CPS packet length {total} exceeds {MAX_CPS_PACKET_LEN} bytes"
                ));
            }
            ops.push(op);
        }

        if ops.is_empty() {
            return Err("AmneziaWG CPS template is empty".into());
        }
        Ok(Self { ops, byte_len: total })
    }

    pub fn byte_len(&self) -> usize {
        self.byte_len
    }

    /// Materialise one UDP signature datagram from this compiled template.
    pub fn generate(&self, rng: &mut impl Rng, counter: u32, unix_secs: u32) -> Vec<u8> {
        const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        let mut out = Vec::with_capacity(self.byte_len);
        for op in &self.ops {
            match op {
                CpsOp::Bytes(literal) => out.extend_from_slice(literal),
                CpsOp::RandomBytes(n) => {
                    let start = out.len();
                    out.resize(start + *n, 0);
                    rng.fill(&mut out[start..]);
                }
                CpsOp::RandomChars(n) => {
                    for _ in 0..*n {
                        let idx = rng.gen_range(0..ALNUM.len());
                        out.push(ALNUM[idx]);
                    }
                }
                CpsOp::RandomDigits(n) => {
                    for _ in 0..*n {
                        out.push(b'0' + rng.gen_range(0..10u8));
                    }
                }
                CpsOp::Timestamp => out.extend_from_slice(&unix_secs.to_be_bytes()),
                CpsOp::Counter => out.extend_from_slice(&counter.to_be_bytes()),
            }
        }
        out
    }
}

/// Ordered sequence of up to five AmneziaWG 2.0 CPS signature packets (`I1`–`I5`)
/// sent ahead of handshake initiation to mimic permitted UDP protocols.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CpsChain {
    templates: Vec<CpsTemplate>,
}

impl CpsChain {
    pub fn is_empty(&self) -> bool {
        self.templates.is_empty()
    }

    pub fn len(&self) -> usize {
        self.templates.len()
    }

    pub fn from_raw(slots: [Option<&str>; 5]) -> Result<Self, String> {
        let mut templates = Vec::new();
        for (idx, slot) in slots.into_iter().enumerate() {
            if let Some(raw) = slot.map(str::trim).filter(|s| !s.is_empty()) {
                let compiled = CpsTemplate::parse(raw)
                    .map_err(|err| format!("I{}: {err}", idx + 1))?;
                templates.push(compiled);
            }
        }
        Ok(Self { templates })
    }

    /// Emit all signature packets in order, advancing `*counter` once per chain.
    pub fn emit(&self, rng: &mut impl Rng, counter: &mut u32) -> Vec<Vec<u8>> {
        if self.templates.is_empty() {
            return Vec::new();
        }
        let unix_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);
        let c = *counter;
        *counter = counter.wrapping_add(1);
        self.templates
            .iter()
            .map(|tpl| tpl.generate(rng, c, unix_secs))
            .collect()
    }
}

/// Ready-to-use AmneziaWG 2.0 CPS mimicry presets for strict UDP whitelists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpsPreset {
    QuicInitial,
    DnsQuery,
    SipInvite,
}

impl CpsPreset {
    pub fn i1_spec(self) -> &'static str {
        match self {
            Self::QuicInitial => "<b 0xc30000000108><r 8><b 0x08><r 8><b 0x004075><r 32>",
            Self::DnsQuery => "<r 2><b 0x010000010000000000000377777706676f6f676c6503636f6d0000010001>",
            Self::SipInvite => "<b 0x494e56495445207369703a><rc 8><b 0x406578616d706c652e636f6d205349502f322e300d0a>",
        }
    }

    pub fn compile(self) -> CpsChain {
        CpsChain::from_raw([Some(self.i1_spec()), None, None, None, None])
            .expect("built-in CPS preset compiles")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RangeU16 {
    pub min: u16,
    pub max: u16,
}

impl RangeU16 {
    pub const fn fixed(value: u16) -> Self {
        Self {
            min: value,
            max: value,
        }
    }

    fn validate(self, name: &str) -> Result<(), String> {
        if self.min > self.max {
            return Err(format!("AmneziaWG {name} range is inverted"));
        }
        Ok(())
    }

    fn choose(self, rng: &mut impl Rng) -> u16 {
        if self.min == self.max {
            self.min
        } else {
            rng.gen_range(self.min..=self.max)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderRange {
    pub min: u32,
    pub max: u32,
}

impl HeaderRange {
    pub const fn fixed(value: u32) -> Self {
        Self {
            min: value,
            max: value,
        }
    }

    fn contains(self, value: u32) -> bool {
        self.min <= value && value <= self.max
    }

    fn validate(self, name: &str) -> Result<(), String> {
        if self.min > self.max {
            return Err(format!("AmneziaWG {name} range is inverted"));
        }
        Ok(())
    }

    fn choose(self, rng: &mut impl Rng) -> u32 {
        if self.min == self.max {
            self.min
        } else {
            rng.gen_range(self.min..=self.max)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AmneziaParams {
    pub junk_count: u16,
    pub junk_size: RangeU16,
    pub init_padding: RangeU16,
    pub response_padding: RangeU16,
    pub cookie_padding: RangeU16,
    pub transport_padding: RangeU16,
    pub init_header: HeaderRange,
    pub response_header: HeaderRange,
    pub cookie_header: HeaderRange,
    pub transport_header: HeaderRange,
}

impl Default for AmneziaParams {
    fn default() -> Self {
        Self {
            junk_count: 0,
            junk_size: RangeU16::fixed(0),
            init_padding: RangeU16::fixed(0),
            response_padding: RangeU16::fixed(0),
            cookie_padding: RangeU16::fixed(0),
            transport_padding: RangeU16::fixed(0),
            init_header: HeaderRange::fixed(HANDSHAKE_INIT),
            response_header: HeaderRange::fixed(HANDSHAKE_RESPONSE),
            cookie_header: HeaderRange::fixed(COOKIE_REPLY),
            transport_header: HeaderRange::fixed(TRANSPORT_DATA),
        }
    }
}

impl AmneziaParams {
    pub fn validate(self) -> Result<(), String> {
        if self.junk_count > MAX_JUNK_COUNT {
            return Err(format!("AmneziaWG junk count exceeds {MAX_JUNK_COUNT}"));
        }
        self.junk_size.validate("junk size")?;
        if self.junk_size.max > MAX_PADDING {
            return Err(format!("AmneziaWG junk size exceeds {MAX_PADDING} bytes"));
        }
        for (name, range) in [
            ("S1", self.init_padding),
            ("S2", self.response_padding),
            ("S3", self.cookie_padding),
            ("S4", self.transport_padding),
        ] {
            range.validate(name)?;
            if range.max > MAX_PADDING {
                return Err(format!("AmneziaWG {name} exceeds {MAX_PADDING} bytes"));
            }
        }
        for (name, range) in [
            ("H1", self.init_header),
            ("H2", self.response_header),
            ("H3", self.cookie_header),
            ("H4", self.transport_header),
        ] {
            range.validate(name)?;
        }
        let headers = [
            ("H1", self.init_header),
            ("H2", self.response_header),
            ("H3", self.cookie_header),
            ("H4", self.transport_header),
        ];
        for (index, (left_name, left)) in headers.iter().enumerate() {
            for (right_name, right) in headers.iter().skip(index + 1) {
                if left.min <= right.max && right.min <= left.max {
                    return Err(format!(
                        "AmneziaWG header ranges {left_name} and {right_name} overlap"
                    ));
                }
            }
        }
        Ok(())
    }

    fn packet_shape(self, kind: PacketKind) -> (RangeU16, HeaderRange) {
        match kind {
            PacketKind::HandshakeInit => (self.init_padding, self.init_header),
            PacketKind::HandshakeResponse => (self.response_padding, self.response_header),
            PacketKind::CookieReply => (self.cookie_padding, self.cookie_header),
            PacketKind::TransportData => (self.transport_padding, self.transport_header),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketKind {
    HandshakeInit,
    HandshakeResponse,
    CookieReply,
    TransportData,
}

impl PacketKind {
    fn standard_type(self) -> u32 {
        match self {
            Self::HandshakeInit => HANDSHAKE_INIT,
            Self::HandshakeResponse => HANDSHAKE_RESPONSE,
            Self::CookieReply => COOKIE_REPLY,
            Self::TransportData => TRANSPORT_DATA,
        }
    }

    fn from_standard_type(value: u32) -> Option<Self> {
        Some(match value {
            HANDSHAKE_INIT => Self::HandshakeInit,
            HANDSHAKE_RESPONSE => Self::HandshakeResponse,
            COOKIE_REPLY => Self::CookieReply,
            TRANSPORT_DATA => Self::TransportData,
            _ => return None,
        })
    }
}

/// Return the standard WireGuard packet kind from its unmodified type word.
pub fn packet_kind(packet: &[u8]) -> Option<PacketKind> {
    let header = packet.get(..4)?.try_into().ok().map(u32::from_le_bytes)?;
    PacketKind::from_standard_type(header)
}

/// Generate the bounded junk datagrams sent before a handshake initiation.
pub fn junk_packets(params: AmneziaParams, rng: &mut impl Rng) -> Result<Vec<Vec<u8>>, String> {
    params.validate()?;
    let mut packets = Vec::with_capacity(params.junk_count as usize);
    for _ in 0..params.junk_count {
        let length = params.junk_size.choose(rng) as usize;
        let mut packet = vec![0u8; length];
        rng.fill(packet.as_mut_slice());
        packets.push(packet);
    }
    Ok(packets)
}

/// Apply the AmneziaWG prefix and dynamic header to one authenticated
/// WireGuard packet produced by the underlying tunnel engine.
pub fn encode_packet(
    params: AmneziaParams,
    packet: &[u8],
    rng: &mut impl Rng,
) -> Result<Vec<u8>, String> {
    params.validate()?;
    let kind = packet_kind(packet).ok_or_else(|| "unknown WireGuard packet type".to_string())?;
    let (padding, header) = params.packet_shape(kind);
    let padding = padding.choose(rng) as usize;
    // Reserve, then write every byte exactly once. Only the padding prefix is
    // zeroed, so `rng.fill` has an initialised slice to overwrite; the header
    // word and the packet body are appended straight onto the end. The old
    // shape `vec![0u8; padding + packet.len()]` memset the whole buffer first,
    // paying a clear over the ~MTU-sized body on every datagram only to
    // overwrite it immediately.
    let mut output = Vec::with_capacity(padding + packet.len());
    output.resize(padding, 0);
    rng.fill(output.as_mut_slice());
    output.extend_from_slice(&header.choose(rng).to_le_bytes());
    output.extend_from_slice(&packet[4..]);
    Ok(output)
}

/// Remove an AmneziaWG prefix and restore the standard WireGuard type word in
/// place, returning the offset at which the rebuilt packet begins. The restored
/// type word overwrites the four H-magic bytes and the authenticated body
/// already follows them, so the caller reads `packet[offset..]` without this
/// path copying the datagram into a fresh `Vec`. Random junk returns `Ok(None)`
/// so callers can ignore it without feeding it into the authenticated tunnel
/// engine.
///
/// The `params` are not re-validated here. Both callers sit on a receive loop
/// holding one immutable config for the life of a session, and both validate it
/// when the session is built (`AmneziaSession::connect`, `WgStack::start`), so
/// validating again per datagram is repetition rather than caution. Measured at
/// a realistic padding width it cost 19 ns against a 6 ns scan, which was most
/// of the cost of receiving a datagram. `encode_packet` does still validate,
/// being reachable from setup as well.
pub fn decode_packet(params: AmneziaParams, packet: &mut [u8]) -> Result<Option<usize>, String> {
    for (kind, (padding, header)) in [
        (
            PacketKind::HandshakeInit,
            params.packet_shape(PacketKind::HandshakeInit),
        ),
        (
            PacketKind::HandshakeResponse,
            params.packet_shape(PacketKind::HandshakeResponse),
        ),
        (
            PacketKind::CookieReply,
            params.packet_shape(PacketKind::CookieReply),
        ),
        (
            PacketKind::TransportData,
            params.packet_shape(PacketKind::TransportData),
        ),
    ] {
        for padding in padding.min as usize..=padding.max as usize {
            if padding > packet.len().saturating_sub(4) {
                continue;
            }
            let value = u32::from_le_bytes(
                packet[padding..padding + 4]
                    .try_into()
                    .expect("four-byte header checked above"),
            );
            if header.contains(value) {
                // Restore the standard WireGuard type word in place over the
                // AmneziaWG H-magic. The rebuilt packet is then `packet[padding..]`:
                // the four type bytes followed by the body already sitting behind
                // them, so the caller slices from the returned offset instead of
                // this path allocating and copying a fresh `Vec` per datagram.
                packet[padding..padding + 4].copy_from_slice(&kind.standard_type().to_le_bytes());
                return Ok(Some(padding));
            }
        }
    }
    Ok(None)
}

/// The minimum client-side parameters needed to carry one IP UDP exchange
/// through a WireGuard peer. The caller supplies the resolved peer endpoint;
/// this keeps DNS and route policy outside the protocol layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireGuardParams {
    pub private_key: [u8; 32],
    pub peer_public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub tunnel_address: IpAddr,
    pub persistent_keepalive: Option<u16>,
    pub obfuscation: AmneziaParams,
}

/// A persistent userspace WireGuard session.
///
/// The session owns the outer UDP socket and boringtun state, so multiple
/// logical UDP datagrams reuse the authenticated peer session instead of
/// performing a new handshake for every packet. Calls must be serialized by
/// the caller; the runtime does that with one async mutex per outbound.
pub struct AmneziaSession {
    socket: UdpSocket,
    tunnel: Tunn,
    endpoint: SocketAddr,
    params: WireGuardParams,
    rng: rand::rngs::StdRng,
    network_buffer: Vec<u8>,
    datagram_buffer: Vec<u8>,
    clear_buffer: Vec<u8>,
    handshaken: bool,
}

impl AmneziaSession {
    pub async fn connect(
        peer_endpoints: &[SocketAddr],
        params: WireGuardParams,
    ) -> Result<Self, String> {
        if peer_endpoints.is_empty() {
            return Err("AmneziaWG has no peer endpoint".into());
        }
        params.obfuscation.validate()?;
        let endpoint = peer_endpoints[0];
        if endpoint.is_ipv4() != params.tunnel_address.is_ipv4() {
            return Err("AmneziaWG peer and tunnel address families differ".into());
        }
        let bind_address: std::net::SocketAddr = if endpoint.is_ipv4() {
            "0.0.0.0:0".parse().expect("a literal bind address")
        } else {
            "[::]:0".parse().expect("a literal bind address")
        };
        // The last-resort transport is the one that most needs to reach the
        // real network rather than the tunnel it is replacing.
        let std_socket = zero_core::platform::bind_protected_udp(bind_address)
            .map_err(|error| format!("AmneziaWG UDP bind: {error}"))?;
        std_socket
            .set_nonblocking(true)
            .map_err(|error| format!("AmneziaWG UDP bind: {error}"))?;
        let socket = UdpSocket::from_std(std_socket)
            .map_err(|error| format!("AmneziaWG UDP bind: {error}"))?;
        let private = boringtun::x25519::StaticSecret::from(params.private_key);
        let peer = boringtun::x25519::PublicKey::from(params.peer_public_key);
        let tunnel = Tunn::new(
            private,
            peer,
            params.preshared_key,
            params.persistent_keepalive,
            rand::random(),
            None,
        );
        Ok(Self {
            socket,
            tunnel,
            endpoint,
            params,
            rng: rand::rngs::StdRng::from_entropy(),
            network_buffer: vec![0u8; 65_535],
            datagram_buffer: vec![0u8; 65_535],
            clear_buffer: vec![0u8; 65_535],
            handshaken: false,
        })
    }

    pub async fn exchange(
        &mut self,
        destination: SocketAddr,
        payload: &[u8],
    ) -> Result<(SocketAddr, Vec<u8>), String> {
        if destination.is_ipv4() != self.params.tunnel_address.is_ipv4() {
            return Err("AmneziaWG tunnel and destination address families differ".into());
        }
        if payload.len() > u16::MAX as usize - 48 {
            return Err("AmneziaWG UDP payload is too large".into());
        }
        let source_port = self
            .socket
            .local_addr()
            .map_err(|error| format!("AmneziaWG local address: {error}"))?
            .port();
        let inner = build_udp_packet(
            self.params.tunnel_address,
            destination.ip(),
            source_port,
            destination.port(),
            payload,
        )?;
        match self.tunnel.encapsulate(&inner, &mut self.network_buffer) {
            TunnResult::WriteToNetwork(packet) => {
                send_wireguard_packet(
                    &self.socket,
                    self.endpoint,
                    self.params.obfuscation,
                    packet,
                    &mut self.rng,
                )
                .await?;
            }
            TunnResult::Err(error) => return Err(format!("AmneziaWG handshake: {error:?}")),
            TunnResult::Done => return Err("AmneziaWG did not produce a packet".into()),
            TunnResult::WriteToTunnelV4(..) | TunnResult::WriteToTunnelV6(..) => {
                return Err("AmneziaWG produced tunnel data before network output".into())
            }
        }

        let result = timeout(Duration::from_secs(8), async {
            loop {
                let (length, source) = self
                    .socket
                    .recv_from(&mut self.datagram_buffer)
                    .await
                    .map_err(|error| format!("AmneziaWG receive: {error}"))?;
                if source != self.endpoint {
                    continue;
                }
                let Some(offset) =
                    decode_packet(self.params.obfuscation, &mut self.datagram_buffer[..length])?
                else {
                    continue;
                };
                let mut state = self.tunnel.decapsulate(
                    Some(source.ip()),
                    &self.datagram_buffer[offset..length],
                    &mut self.clear_buffer,
                );
                loop {
                    match state {
                        TunnResult::WriteToNetwork(packet) => {
                            send_wireguard_packet(
                                &self.socket,
                                self.endpoint,
                                self.params.obfuscation,
                                packet,
                                &mut self.rng,
                            )
                            .await?;
                            state = self.tunnel.decapsulate(None, &[], &mut self.clear_buffer);
                        }
                        TunnResult::WriteToTunnelV4(packet, _) => {
                            return parse_ipv4_udp_packet(packet);
                        }
                        TunnResult::WriteToTunnelV6(packet, _) => {
                            return parse_ipv6_udp_packet(packet);
                        }
                        TunnResult::Done => break,
                        TunnResult::Err(error) => {
                            return Err(format!("AmneziaWG datagram authentication: {error:?}"));
                        }
                    }
                }
            }
        })
        .await
        .map_err(|_| "AmneziaWG UDP response timed out".to_string())??;
        self.handshaken = true;
        Ok(result)
    }

    pub fn is_handshaken(&self) -> bool {
        self.handshaken
    }
}

/// Carry one UDP datagram through a temporary WireGuard/AmneziaWG session.
/// Callers handling multiple datagrams should keep an [`AmneziaSession`] and
/// use its `exchange` method instead.
pub async fn exchange_udp(
    peer_endpoints: &[SocketAddr],
    params: &WireGuardParams,
    destination: SocketAddr,
    payload: &[u8],
) -> Result<(SocketAddr, Vec<u8>), String> {
    let mut session = AmneziaSession::connect(peer_endpoints, *params).await?;
    session.exchange(destination, payload).await
}

async fn send_wireguard_packet(
    socket: &UdpSocket,
    endpoint: SocketAddr,
    params: AmneziaParams,
    packet: &[u8],
    rng: &mut impl Rng,
) -> Result<(), String> {
    if packet_kind(packet) == Some(PacketKind::HandshakeInit) {
        for junk in junk_packets(params, rng)? {
            socket
                .send_to(&junk, endpoint)
                .await
                .map_err(|error| format!("AmneziaWG junk packet: {error}"))?;
        }
    }
    let encoded = encode_packet(params, packet, rng)?;
    socket
        .send_to(&encoded, endpoint)
        .await
        .map_err(|error| format!("AmneziaWG packet: {error}"))?;
    Ok(())
}

fn build_udp_packet(
    source: IpAddr,
    destination: IpAddr,
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let udp_len = 8usize
        .checked_add(payload.len())
        .ok_or_else(|| "AmneziaWG UDP length overflow".to_string())?;
    if udp_len > u16::MAX as usize {
        return Err("AmneziaWG UDP packet is too large".into());
    }
    let header_len = match (source, destination) {
        (IpAddr::V4(_), IpAddr::V4(_)) => 20,
        (IpAddr::V6(_), IpAddr::V6(_)) => 40,
        _ => return Err("AmneziaWG tunnel and destination address families differ".into()),
    };
    // Only IPv4 states its own total length in a 16-bit field; the IPv6 payload
    // field holds `udp_len`, which the check above already bounds.
    let total_len = header_len + udp_len;
    if header_len == 20 && total_len > u16::MAX as usize {
        return Err("AmneziaWG IPv4 packet is too large".into());
    }

    // One buffer, payload copied once: the shape this replaces built the UDP
    // segment separately, copied it behind the header, then summed a third
    // buffer holding another copy. Only the head is zeroed — the UDP checksum
    // field must be clear until the pass below, and the IP bytes are all
    // written by hand. Past ~1 KiB the clearing is real stores over bytes about
    // to be overwritten, so the buffer is reserved instead and grown.
    let head_len = header_len + 8;
    let (mut packet, payload_to_append) = if payload.len() < 1024 {
        let mut packet = vec![0u8; total_len];
        packet[head_len..].copy_from_slice(payload);
        (packet, false)
    } else {
        let mut packet = Vec::with_capacity(total_len);
        packet.resize(head_len, 0);
        (packet, true)
    };
    packet[header_len..header_len + 2].copy_from_slice(&source_port.to_be_bytes());
    packet[header_len + 2..header_len + 4].copy_from_slice(&destination_port.to_be_bytes());
    packet[header_len + 4..header_len + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    if payload_to_append {
        packet.extend_from_slice(payload);
    }

    let checksum = udp_checksum(source, destination, &packet[header_len..]);
    packet[header_len + 6..header_len + 8].copy_from_slice(&checksum.to_be_bytes());

    // The IP header does not enter the UDP pseudo-header as bytes, only as the
    // addresses and protocol already passed above, so it can go in afterwards
    // and be summed on its own.
    match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
            packet[8] = 64;
            packet[9] = 17;
            packet[12..16].copy_from_slice(&source.octets());
            packet[16..20].copy_from_slice(&destination.octets());
            let checksum = internet_checksum(&packet[..20]);
            packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
            packet[6] = 17;
            packet[7] = 64;
            packet[8..24].copy_from_slice(&source.octets());
            packet[24..40].copy_from_slice(&destination.octets());
        }
        _ => unreachable!(),
    }
    Ok(packet)
}

fn parse_ipv4_udp_packet(packet: &[u8]) -> Result<(SocketAddr, Vec<u8>), String> {
    if packet.len() < 28 || packet[0] >> 4 != 4 || packet[9] != 17 {
        return Err("AmneziaWG returned a non-UDP IPv4 packet".into());
    }
    let ihl = (packet[0] & 0x0f) as usize * 4;
    let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if ihl < 20 || total < ihl + 8 || total > packet.len() {
        return Err("AmneziaWG returned a truncated IPv4 UDP packet".into());
    }
    let udp = &packet[ihl..total];
    let length = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if length < 8 || length > udp.len() {
        return Err("AmneziaWG returned an invalid UDP length".into());
    }
    let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let port = u16::from_be_bytes([udp[0], udp[1]]);
    Ok((
        SocketAddr::new(IpAddr::V4(source), port),
        udp[8..length].to_vec(),
    ))
}

fn parse_ipv6_udp_packet(packet: &[u8]) -> Result<(SocketAddr, Vec<u8>), String> {
    if packet.len() < 48 || packet[0] >> 4 != 6 || packet[6] != 17 {
        return Err("AmneziaWG returned a non-UDP IPv6 packet".into());
    }
    let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    if payload_len < 8 || 40 + payload_len > packet.len() {
        return Err("AmneziaWG returned a truncated IPv6 UDP packet".into());
    }
    let udp = &packet[40..40 + payload_len];
    let length = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if length < 8 || length > udp.len() {
        return Err("AmneziaWG returned an invalid IPv6 UDP length".into());
    }
    let mut source = [0u8; 16];
    source.copy_from_slice(&packet[8..24]);
    let port = u16::from_be_bytes([udp[0], udp[1]]);
    Ok((
        SocketAddr::new(IpAddr::V6(source.into()), port),
        udp[8..length].to_vec(),
    ))
}

// The pseudo-header is summed in place rather than assembled into a buffer in
// front of a copy of the datagram: every piece of it is an even number of
// bytes, so the 16-bit word boundaries of the concatenation are exactly the
// boundaries within each piece, and one's-complement addition makes the total
// of the parts equal to the total of the whole. Same number, no allocation and
// no second copy of the payload on a path that runs once per packet.
//
// The odd byte can only land at the very end of the concatenation, because a
// pseudo-header is even-length; padding it with a zero is what the buffered
// version did by construction.
fn udp_checksum(source: IpAddr, destination: IpAddr, udp: &[u8]) -> u16 {
    let sum = match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            let mut sum = checksum_add(0, &source.octets());
            sum = checksum_add(sum, &destination.octets());
            sum = checksum_add(sum, &[0, 17]);
            sum = checksum_add(sum, &(udp.len() as u16).to_be_bytes());
            checksum_add(sum, udp)
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            let mut sum = checksum_add(0, &source.octets());
            sum = checksum_add(sum, &destination.octets());
            sum = checksum_add(sum, &(udp.len() as u32).to_be_bytes());
            sum = checksum_add(sum, &[0, 0, 0, 17]);
            checksum_add(sum, udp)
        }
        _ => return 0,
    };
    nonzero_checksum(checksum_finish(sum))
}

fn internet_checksum(bytes: &[u8]) -> u16 {
    checksum_finish(checksum_add(0, bytes))
}

/// Add `bytes` to a running one's-complement sum of 16-bit big-endian words,
/// accumulated in the machine's own byte order and rotated back once by
/// [`checksum_finish`].
///
/// Folding a carry is reduction modulo 2^16 - 1, and in that modulus 2^16 == 1,
/// so 2^32 - 1 = (2^16 - 1)(2^16 + 1) means a 32-bit word read straight out of
/// the buffer already carries the residue of the two 16-bit words inside it:
/// one load and one add per four bytes, over eight independent accumulators so
/// the adds do not serialize.
///
/// Byte order falls out of the same argument. Swapping a word's halves is
/// multiplication by 2^8, which is its own inverse mod 2^16 - 1 and distributes
/// over a sum, so the native-order total is the native-order image of the sum
/// asked for and one swap on the 16-bit residue settles it: `rev` per word
/// becomes `rev` per packet.
///
/// Zero is the one value a residue class cannot decide, but a sum of
/// non-negative words is zero only if every byte was, and a swap preserves both
/// 0x0000 and 0xffff. Four bytes contribute at most 2^32, so 64 bits cannot
/// wrap for any datagram.
fn checksum_add(mut sum: u64, bytes: &[u8]) -> u64 {
    let (groups, rest) = bytes.as_chunks::<32>();
    let (mut a, mut b, mut c, mut d) = (0u64, 0u64, 0u64, 0u64);
    let (mut e, mut f, mut g, mut h) = (0u64, 0u64, 0u64, 0u64);
    for word in groups {
        a += u32::from_le_bytes([word[0], word[1], word[2], word[3]]) as u64;
        b += u32::from_le_bytes([word[4], word[5], word[6], word[7]]) as u64;
        c += u32::from_le_bytes([word[8], word[9], word[10], word[11]]) as u64;
        d += u32::from_le_bytes([word[12], word[13], word[14], word[15]]) as u64;
        e += u32::from_le_bytes([word[16], word[17], word[18], word[19]]) as u64;
        f += u32::from_le_bytes([word[20], word[21], word[22], word[23]]) as u64;
        g += u32::from_le_bytes([word[24], word[25], word[26], word[27]]) as u64;
        h += u32::from_le_bytes([word[28], word[29], word[30], word[31]]) as u64;
    }
    sum += ((a + b) + (c + d)) + ((e + f) + (g + h));
    let (words, tail) = rest.as_chunks::<4>();
    for word in words {
        sum += u32::from_le_bytes(*word) as u64;
    }
    let (pairs, odd) = tail.as_chunks::<2>();
    for pair in pairs {
        sum += u16::from_le_bytes(*pair) as u64;
    }
    if let [last] = odd {
        // A trailing odd byte is the high half of a word padded with a zero low
        // half, so big-endian it is worth `last << 8` and in this convention it
        // is worth exactly `last`.
        sum += *last as u64;
    }
    sum
}

/// Fold an accumulated native-order sum to a 16-bit residue, rotate it back to
/// big-endian word order, and complement it. See [`checksum_add`] for why the
/// rotation is the whole of the endianness correction.
fn checksum_finish(mut sum: u64) -> u16 {
    while sum > u16::MAX as u64 {
        sum = (sum & u16::MAX as u64) + (sum >> 16);
    }
    !((sum as u16).swap_bytes())
}

fn nonzero_checksum(checksum: u16) -> u16 {
    if checksum == 0 {
        0xffff
    } else {
        checksum
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> AmneziaParams {
        AmneziaParams {
            junk_count: 5,
            junk_size: RangeU16 { min: 50, max: 100 },
            init_padding: RangeU16::fixed(7),
            response_padding: RangeU16::fixed(8),
            cookie_padding: RangeU16::fixed(9),
            transport_padding: RangeU16::fixed(10),
            init_header: HeaderRange::fixed(101),
            response_header: HeaderRange::fixed(202),
            cookie_header: HeaderRange::fixed(303),
            transport_header: HeaderRange::fixed(404),
        }
    }

    #[test]
    fn every_packet_kind_roundtrips_with_prefix_and_magic() {
        let params = params();
        let mut rng = rand::thread_rng();
        for kind in [
            PacketKind::HandshakeInit,
            PacketKind::HandshakeResponse,
            PacketKind::CookieReply,
            PacketKind::TransportData,
        ] {
            let mut packet = kind.standard_type().to_le_bytes().to_vec();
            packet.extend_from_slice(b"authenticated payload");
            let mut encoded = encode_packet(params, &packet, &mut rng).unwrap();
            assert_eq!(
                u32::from_le_bytes(
                    encoded[params.packet_shape(kind).0.min as usize..][..4]
                        .try_into()
                        .unwrap()
                ),
                params.packet_shape(kind).1.min
            );
            let offset = decode_packet(params, &mut encoded)
                .unwrap()
                .expect("a well-formed packet decodes");
            assert_eq!(&encoded[offset..], packet.as_slice());
        }
    }

    #[test]
    fn junk_packets_are_bounded_and_randomly_filled() {
        let mut rng = rand::thread_rng();
        let packets = junk_packets(params(), &mut rng).unwrap();
        assert_eq!(packets.len(), 5);
        assert!(packets
            .iter()
            .all(|packet| (50..=100).contains(&packet.len())));
    }

    /// `decode_packet` no longer validates per datagram, so what it used to
    /// guarantee is asserted at the boundary it is now made at. These are the
    /// same three rejections `validate` performs.
    #[test]
    fn an_unusable_config_is_refused_before_any_datagram_is_decoded() {
        let mut too_much_junk = params();
        too_much_junk.junk_count = MAX_JUNK_COUNT + 1;
        assert!(too_much_junk.validate().is_err());

        let mut inverted = params();
        inverted.init_padding = RangeU16 { min: 200, max: 100 };
        assert!(inverted.validate().is_err());

        // Overlapping header ranges are ambiguous, so they are refused too.
        let mut overlapping = params();
        overlapping.transport_header = HeaderRange { min: 100, max: 102 };
        assert!(overlapping.validate().is_err());
    }

    #[test]
    fn invalid_or_ambiguous_parameters_fail_closed() {
        let mut invalid = params();
        invalid.response_header = HeaderRange::fixed(101);
        assert!(invalid.validate().is_err());
        let mut invalid = params();
        invalid.junk_size = RangeU16 { min: 101, max: 50 };
        assert!(junk_packets(invalid, &mut rand::thread_rng()).is_err());
        assert_eq!(decode_packet(params(), &mut [1, 2, 3, 4, 5]).unwrap(), None);
    }

    #[test]
    fn ipv6_udp_inner_packet_roundtrips() {
        let source = "fd00::2".parse::<IpAddr>().unwrap();
        let destination = "2001:db8::53".parse::<IpAddr>().unwrap();
        let packet = build_udp_packet(source, destination, 40123, 53, b"hello").unwrap();
        let (returned, payload) = parse_ipv6_udp_packet(&packet).unwrap();
        assert_eq!(returned, SocketAddr::new(source, 40123));
        assert_eq!(payload, b"hello");
    }

    /// The packet is built two ways depending on payload size, and the
    /// threshold sits inside the range a real datagram spans, so both branches
    /// have to be shown to produce the same header, payload and checksums.
    #[test]
    fn both_buffer_shapes_build_the_same_packet_across_the_threshold() {
        for (source, destination) in [
            (
                IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)),
                IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)),
            ),
            (
                IpAddr::V6("fd00::2".parse::<std::net::Ipv6Addr>().unwrap()),
                IpAddr::V6("2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap()),
            ),
        ] {
            for payload_len in [0usize, 1, 1023, 1024, 1025, 1252, 9000] {
                let payload: Vec<u8> = (0..payload_len)
                    .map(|index| (index * 31 + 7) as u8)
                    .collect();
                let packet = build_udp_packet(source, destination, 40123, 53, &payload).unwrap();
                let header_len = if source.is_ipv4() { 20 } else { 40 };
                let (address, returned) = if source.is_ipv4() {
                    parse_ipv4_udp_packet(&packet).unwrap()
                } else {
                    parse_ipv6_udp_packet(&packet).unwrap()
                };
                assert_eq!(address, SocketAddr::new(source, 40123), "{payload_len}");
                assert_eq!(returned, payload, "payload at {payload_len}");
                let udp = &packet[header_len..];
                assert_eq!(u16::from_be_bytes([udp[4], udp[5]]), udp.len() as u16);
                // Both checksums cover the bytes with their own field clear.
                let mut for_sum = udp.to_vec();
                for_sum[6..8].fill(0);
                assert_eq!(
                    u16::from_be_bytes([udp[6], udp[7]]),
                    udp_checksum(source, destination, &for_sum),
                    "udp checksum at {payload_len}"
                );
                if source.is_ipv4() {
                    let mut header = packet[..20].to_vec();
                    header[10..12].fill(0);
                    assert_eq!(
                        u16::from_be_bytes([packet[10], packet[11]]),
                        internet_checksum(&header),
                        "ip checksum at {payload_len}"
                    );
                    assert_eq!(
                        u16::from_be_bytes([packet[2], packet[3]]),
                        packet.len() as u16
                    );
                }
            }
        }
    }

    #[test]
    fn cps_template_parses_all_tags_and_emits_expected_lengths() {
        let tpl = CpsTemplate::parse("<b 0xc0ffee><r 4><rc 5><rd 3><t><c>").unwrap();
        assert_eq!(tpl.byte_len(), 3 + 4 + 5 + 3 + 4 + 4);
        let mut rng = rand::rngs::StdRng::seed_from_u64(42);
        let pkt = tpl.generate(&mut rng, 0x0102_0304, 0x1122_3344);
        assert_eq!(pkt.len(), tpl.byte_len());
        assert_eq!(&pkt[..3], &[0xc0, 0xff, 0xee]);
        assert!(pkt[7..12].iter().all(|b| b.is_ascii_alphanumeric()));
        assert!(pkt[12..15].iter().all(|b| b.is_ascii_digit()));
        assert_eq!(&pkt[15..19], &0x1122_3344u32.to_be_bytes());
        assert_eq!(&pkt[19..23], &0x0102_0304u32.to_be_bytes());
    }

    #[test]
    fn cps_rejects_malformed_hex_and_oversized_packets() {
        assert!(CpsTemplate::parse("<b 0x123>").is_err());
        assert!(CpsTemplate::parse("<b 0xzz>").is_err());
        assert!(CpsTemplate::parse("<r 5000>").is_err());
        assert!(CpsTemplate::parse("").is_err());
        assert!(CpsTemplate::parse("<unknown 4>").is_err());
    }

    #[test]
    fn built_in_cps_presets_compile_and_advance_counter() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(7);
        let mut counter = 10u32;
        for preset in [CpsPreset::QuicInitial, CpsPreset::DnsQuery, CpsPreset::SipInvite] {
            let chain = preset.compile();
            assert_eq!(chain.len(), 1);
            let emitted = chain.emit(&mut rng, &mut counter);
            assert_eq!(emitted.len(), 1);
            assert!(!emitted[0].is_empty());
        }
        assert_eq!(counter, 13);
    }
}

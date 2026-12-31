//! Clean-room async OpenVPN TCP (2-byte BE length-prefixed) and UDP transport
//! framing driver with a TLS control-channel bridge.
//!
//! Designed to stay self-contained so higher layers (e.g. `zero-protocol::openvpn`
//! and `zero-runtime`) can plug in `.ovpn` profiles, data-channel crypto, and
//! TLS stacks directly without circular dependencies.

use std::collections::{HashSet, VecDeque};
use std::io;
use std::net::SocketAddr;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use zero_core::BoxStream;

/// OpenVPN packet opcodes (high 5 bits of byte 0).
pub const OP_CONTROL_HARD_RESET_CLIENT_V1: u8 = 1;
pub const OP_CONTROL_HARD_RESET_SERVER_V1: u8 = 2;
pub const OP_CONTROL_SOFT_RESET_V1: u8 = 3;
pub const OP_CONTROL_V1: u8 = 4;
pub const OP_ACK_V1: u8 = 5;
pub const OP_DATA_V1: u8 = 6;
pub const OP_CONTROL_HARD_RESET_CLIENT_V2: u8 = 7;
pub const OP_CONTROL_HARD_RESET_SERVER_V2: u8 = 8;
pub const OP_DATA_V2: u8 = 9;

/// Maximum TCP frame payload size (2-byte big-endian length prefix).
pub const MAX_TCP_FRAME: usize = u16::MAX as usize;
/// Conservative control-channel chunk size keeping UDP packets under MTU.
pub const MAX_CONTROL_CHUNK: usize = 1100;
/// Maximum number of ACK IDs permitted in a single OpenVPN packet header.
pub const MAX_ACK_IDS: usize = 64;

/// Standard OpenVPN 16-byte ping keepalive payload magic.
pub const OPENVPN_PING_PAYLOAD: [u8; 16] = [
    0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb, 0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48,
];

/// Returns `true` when `payload` equals the OpenVPN keepalive ping magic.
pub fn is_ping_payload(payload: &[u8]) -> bool {
    payload == OPENVPN_PING_PAYLOAD
}

/// Decoded OpenVPN v2 wire packet (unencrypted framing layer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OvpnPacket {
    pub opcode: u8,
    pub key_id: u8,
    pub session_id: [u8; 8],
    pub peer_id: Option<[u8; 3]>,
    pub ack_packet_ids: Vec<u32>,
    pub remote_session_id: Option<[u8; 8]>,
    pub message_packet_id: Option<u32>,
    pub payload: Vec<u8>,
}

impl OvpnPacket {
    pub fn encode(&self) -> Result<Vec<u8>, String> {
        if self.key_id > 7 {
            return Err("OpenVPN key_id must fit in 3 bits (0..=7)".into());
        }
        if self.opcode > 31 {
            return Err("OpenVPN opcode must fit in 5 bits (0..=31)".into());
        }
        let first = (self.opcode << 3) | (self.key_id & 0x07);
        match self.opcode {
            OP_DATA_V1 => {
                let mut out = Vec::with_capacity(1 + self.payload.len());
                out.push(first);
                out.extend_from_slice(&self.payload);
                Ok(out)
            }
            OP_DATA_V2 => {
                let peer_id = self.peer_id.unwrap_or([0, 0, 0]);
                let mut out = Vec::with_capacity(4 + self.payload.len());
                out.push(first);
                out.extend_from_slice(&peer_id);
                out.extend_from_slice(&self.payload);
                Ok(out)
            }
            OP_ACK_V1
            | OP_CONTROL_V1
            | OP_CONTROL_SOFT_RESET_V1
            | OP_CONTROL_HARD_RESET_CLIENT_V1
            | OP_CONTROL_HARD_RESET_SERVER_V1
            | OP_CONTROL_HARD_RESET_CLIENT_V2
            | OP_CONTROL_HARD_RESET_SERVER_V2 => {
                if self.ack_packet_ids.len() > MAX_ACK_IDS {
                    return Err("OpenVPN packet carries too many ACK IDs".into());
                }
                let mut out = Vec::with_capacity(
                    1 + 8 + 1 + self.ack_packet_ids.len() * 4 + 8 + 4 + self.payload.len(),
                );
                out.push(first);
                out.extend_from_slice(&self.session_id);
                out.push(self.ack_packet_ids.len() as u8);
                for id in &self.ack_packet_ids {
                    out.extend_from_slice(&id.to_be_bytes());
                }
                if !self.ack_packet_ids.is_empty() {
                    let remote = self
                        .remote_session_id
                        .ok_or("OpenVPN packet with ACKs missing remote_session_id")?;
                    out.extend_from_slice(&remote);
                }
                if self.opcode != OP_ACK_V1 {
                    let msg_id = self
                        .message_packet_id
                        .ok_or("OpenVPN control/reset packet missing message_packet_id")?;
                    out.extend_from_slice(&msg_id.to_be_bytes());
                    out.extend_from_slice(&self.payload);
                }
                Ok(out)
            }
            other => Err(format!("unsupported OpenVPN opcode {other}")),
        }
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        let first = *bytes.first().ok_or("OpenVPN packet is empty")?;
        let opcode = first >> 3;
        let key_id = first & 0x07;
        match opcode {
            OP_DATA_V1 => Ok(Self {
                opcode,
                key_id,
                session_id: [0; 8],
                peer_id: None,
                ack_packet_ids: Vec::new(),
                remote_session_id: None,
                message_packet_id: None,
                payload: bytes[1..].to_vec(),
            }),
            OP_DATA_V2 => {
                if bytes.len() < 4 {
                    return Err("OpenVPN P_DATA_V2 packet truncated".into());
                }
                let peer_id = [bytes[1], bytes[2], bytes[3]];
                Ok(Self {
                    opcode,
                    key_id,
                    session_id: [0; 8],
                    peer_id: Some(peer_id),
                    ack_packet_ids: Vec::new(),
                    remote_session_id: None,
                    message_packet_id: None,
                    payload: bytes[4..].to_vec(),
                })
            }
            OP_ACK_V1
            | OP_CONTROL_V1
            | OP_CONTROL_SOFT_RESET_V1
            | OP_CONTROL_HARD_RESET_CLIENT_V1
            | OP_CONTROL_HARD_RESET_SERVER_V1
            | OP_CONTROL_HARD_RESET_CLIENT_V2
            | OP_CONTROL_HARD_RESET_SERVER_V2 => {
                if bytes.len() < 10 {
                    return Err("OpenVPN control/ACK packet truncated".into());
                }
                let mut session_id = [0u8; 8];
                session_id.copy_from_slice(&bytes[1..9]);
                let ack_count = bytes[9] as usize;
                if ack_count > MAX_ACK_IDS {
                    return Err(format!("OpenVPN ACK count {ack_count} exceeds {MAX_ACK_IDS}"));
                }
                let mut cursor = 10usize;
                let ack_bytes = ack_count * 4;
                if cursor + ack_bytes > bytes.len() {
                    return Err("OpenVPN ACK array truncated".into());
                }
                let mut ack_packet_ids = Vec::with_capacity(ack_count);
                for _ in 0..ack_count {
                    let id = u32::from_be_bytes([
                        bytes[cursor],
                        bytes[cursor + 1],
                        bytes[cursor + 2],
                        bytes[cursor + 3],
                    ]);
                    ack_packet_ids.push(id);
                    cursor += 4;
                }
                let remote_session_id = if ack_count > 0 {
                    if cursor + 8 > bytes.len() {
                        return Err("OpenVPN remote session_id truncated".into());
                    }
                    let mut remote = [0u8; 8];
                    remote.copy_from_slice(&bytes[cursor..cursor + 8]);
                    cursor += 8;
                    Some(remote)
                } else {
                    None
                };
                let (message_packet_id, payload) = if opcode == OP_ACK_V1 {
                    (None, Vec::new())
                } else {
                    if cursor + 4 > bytes.len() {
                        return Err("OpenVPN message_packet_id truncated".into());
                    }
                    let msg_id = u32::from_be_bytes([
                        bytes[cursor],
                        bytes[cursor + 1],
                        bytes[cursor + 2],
                        bytes[cursor + 3],
                    ]);
                    cursor += 4;
                    (Some(msg_id), bytes[cursor..].to_vec())
                };
                Ok(Self {
                    opcode,
                    key_id,
                    session_id,
                    peer_id: None,
                    ack_packet_ids,
                    remote_session_id,
                    message_packet_id,
                    payload,
                })
            }
            other => Err(format!("unsupported OpenVPN opcode {other}")),
        }
    }
}

/// 2-byte big-endian length-prefixed OpenVPN TCP transport.
pub struct OvpnTcpTransport<S> {
    inner: S,
}

impl<S: AsyncRead + AsyncWrite + Unpin> OvpnTcpTransport<S> {
    pub fn new(inner: S) -> Self {
        Self { inner }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    pub async fn write_frame(&mut self, frame: &[u8]) -> Result<(), String> {
        if frame.is_empty() || frame.len() > MAX_TCP_FRAME {
            return Err(format!(
                "OpenVPN TCP frame length {} out of range 1..={MAX_TCP_FRAME}",
                frame.len()
            ));
        }
        let len_bytes = (frame.len() as u16).to_be_bytes();
        self.inner
            .write_all(&len_bytes)
            .await
            .map_err(|e| format!("OpenVPN TCP write length: {e}"))?;
        self.inner
            .write_all(frame)
            .await
            .map_err(|e| format!("OpenVPN TCP write frame: {e}"))?;
        self.inner
            .flush()
            .await
            .map_err(|e| format!("OpenVPN TCP flush: {e}"))
    }

    /// Read one framed packet; returns `Ok(None)` on clean EOF at a frame boundary.
    pub async fn read_frame(&mut self) -> Result<Option<Vec<u8>>, String> {
        let mut len_buf = [0u8; 2];
        match self.inner.read_exact(&mut len_buf).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(format!("OpenVPN TCP read length: {e}")),
        }
        let len = u16::from_be_bytes(len_buf) as usize;
        if len == 0 {
            return Err("OpenVPN TCP received zero-length frame".into());
        }
        let mut frame = vec![0u8; len];
        self.inner
            .read_exact(&mut frame)
            .await
            .map_err(|e| format!("OpenVPN TCP read frame: {e}"))?;
        Ok(Some(frame))
    }

    pub async fn write_packet(&mut self, packet: &OvpnPacket) -> Result<(), String> {
        let bytes = packet.encode()?;
        self.write_frame(&bytes).await
    }

    pub async fn read_packet(&mut self) -> Result<Option<OvpnPacket>, String> {
        match self.read_frame().await? {
            Some(frame) => OvpnPacket::decode(&frame).map(Some),
            None => Ok(None),
        }
    }
}

/// UDP datagram OpenVPN transport.
pub struct OvpnUdpTransport {
    socket: UdpSocket,
    peer: SocketAddr,
}

impl OvpnUdpTransport {
    pub async fn bind(bind_addr: SocketAddr, peer: SocketAddr) -> Result<Self, String> {
        let std_sock = zero_core::platform::bind_protected_udp(bind_addr)
            .map_err(|e| format!("OpenVPN UDP bind: {e}"))?;
        std_sock
            .set_nonblocking(true)
            .map_err(|e| format!("OpenVPN UDP nonblocking: {e}"))?;
        let socket =
            UdpSocket::from_std(std_sock).map_err(|e| format!("OpenVPN UDP wrap: {e}"))?;
        Ok(Self { socket, peer })
    }

    pub fn from_socket(socket: UdpSocket, peer: SocketAddr) -> Self {
        Self { socket, peer }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.peer
    }

    pub async fn write_frame(&self, frame: &[u8]) -> Result<(), String> {
        self.socket
            .send_to(frame, self.peer)
            .await
            .map_err(|e| format!("OpenVPN UDP send: {e}"))?;
        Ok(())
    }

    pub async fn read_frame(&self) -> Result<Option<Vec<u8>>, String> {
        let mut buf = vec![0u8; 65535];
        let (n, _from) = self
            .socket
            .recv_from(&mut buf)
            .await
            .map_err(|e| format!("OpenVPN UDP recv: {e}"))?;
        buf.truncate(n);
        Ok(Some(buf))
    }

    pub async fn write_packet(&self, packet: &OvpnPacket) -> Result<(), String> {
        let bytes = packet.encode()?;
        self.write_frame(&bytes).await
    }

    pub async fn read_packet(&self) -> Result<Option<OvpnPacket>, String> {
        match self.read_frame().await? {
            Some(frame) => OvpnPacket::decode(&frame).map(Some),
            None => Ok(None),
        }
    }
}

/// Unified async OpenVPN transport over TCP or UDP.
pub enum OvpnTransport {
    Tcp(OvpnTcpTransport<BoxStream>),
    Udp(OvpnUdpTransport),
}

impl OvpnTransport {
    pub fn tcp<S>(stream: S) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::Tcp(OvpnTcpTransport::new(zero_core::boxed(stream)))
    }

    pub fn udp(transport: OvpnUdpTransport) -> Self {
        Self::Udp(transport)
    }

    pub async fn write_packet(&mut self, packet: &OvpnPacket) -> Result<(), String> {
        match self {
            Self::Tcp(t) => t.write_packet(packet).await,
            Self::Udp(u) => u.write_packet(packet).await,
        }
    }

    pub async fn read_packet(&mut self) -> Result<Option<OvpnPacket>, String> {
        match self {
            Self::Tcp(t) => t.read_packet().await,
            Self::Udp(u) => u.read_packet().await,
        }
    }
}

/// Event yielded by [`OvpnSessionDriver::recv_event`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OvpnEvent {
    ControlData(Vec<u8>),
    AckOnly(Vec<u32>),
    Data {
        v2: bool,
        peer_id: Option<[u8; 3]>,
        payload: Vec<u8>,
    },
    Ping,
    DuplicateControl(u32),
    Closed,
}

/// Session framing driver managing hard reset, message/ACK sequencing,
/// duplicate suppression, ping detection, and clean close.
#[derive(Debug)]
pub struct OvpnSessionDriver {
    local_session_id: [u8; 8],
    remote_session_id: Option<[u8; 8]>,
    key_id: u8,
    next_msg_id: u32,
    pending_acks: VecDeque<u32>,
    received_msg_ids: HashSet<u32>,
    acked_by_peer: HashSet<u32>,
    pings_seen: u64,
    closed: bool,
}

impl OvpnSessionDriver {
    pub fn new_client(local_session_id: [u8; 8]) -> Self {
        Self {
            local_session_id,
            remote_session_id: None,
            key_id: 0,
            next_msg_id: 0,
            pending_acks: VecDeque::new(),
            received_msg_ids: HashSet::new(),
            acked_by_peer: HashSet::new(),
            pings_seen: 0,
            closed: false,
        }
    }

    pub fn new_server(local_session_id: [u8; 8]) -> Self {
        Self::new_client(local_session_id)
    }

    pub fn local_session_id(&self) -> &[u8; 8] {
        &self.local_session_id
    }

    pub fn remote_session_id(&self) -> Option<&[u8; 8]> {
        self.remote_session_id.as_ref()
    }

    pub fn pings_seen(&self) -> u64 {
        self.pings_seen
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    pub fn is_acked_by_peer(&self, msg_id: u32) -> bool {
        self.acked_by_peer.contains(&msg_id)
    }

    pub fn close(&mut self) {
        self.closed = true;
    }

    /// Perform client-side `P_CONTROL_HARD_RESET_CLIENT_V2` <-> `SERVER_V2`
    /// exchange and acknowledge the server's reset packet.
    pub async fn client_hard_reset(
        &mut self,
        transport: &mut OvpnTransport,
    ) -> Result<[u8; 8], String> {
        let reset_id = self.take_next_msg_id();
        let req = OvpnPacket {
            opcode: OP_CONTROL_HARD_RESET_CLIENT_V2,
            key_id: self.key_id,
            session_id: self.local_session_id,
            peer_id: None,
            ack_packet_ids: Vec::new(),
            remote_session_id: None,
            message_packet_id: Some(reset_id),
            payload: Vec::new(),
        };
        transport.write_packet(&req).await?;

        let reply = transport
            .read_packet()
            .await?
            .ok_or("OpenVPN closed during hard reset")?;
        if reply.opcode != OP_CONTROL_HARD_RESET_SERVER_V2 {
            return Err(format!(
                "expected P_CONTROL_HARD_RESET_SERVER_V2, got opcode {}",
                reply.opcode
            ));
        }
        self.remote_session_id = Some(reply.session_id);
        for ack in &reply.ack_packet_ids {
            self.acked_by_peer.insert(*ack);
        }
        if !reply.ack_packet_ids.contains(&reset_id) {
            return Err("OpenVPN server hard reset did not ACK client reset packet".into());
        }
        if let Some(msg_id) = reply.message_packet_id {
            self.record_incoming_msg_id(msg_id);
        }
        let _ = self.send_ack(transport).await?;
        Ok(reply.session_id)
    }

    /// Perform server-side hard-reset accept: receive client V2 reset, send
    /// server V2 reset ACKing it, and return the client's session ID.
    pub async fn server_accept_reset(
        &mut self,
        transport: &mut OvpnTransport,
    ) -> Result<[u8; 8], String> {
        let req = transport
            .read_packet()
            .await?
            .ok_or("OpenVPN closed before client hard reset")?;
        if req.opcode != OP_CONTROL_HARD_RESET_CLIENT_V2 {
            return Err(format!(
                "expected P_CONTROL_HARD_RESET_CLIENT_V2, got opcode {}",
                req.opcode
            ));
        }
        self.remote_session_id = Some(req.session_id);
        if let Some(msg_id) = req.message_packet_id {
            self.record_incoming_msg_id(msg_id);
        }
        let acks = self.drain_acks();
        let reset_id = self.take_next_msg_id();
        let reply = OvpnPacket {
            opcode: OP_CONTROL_HARD_RESET_SERVER_V2,
            key_id: self.key_id,
            session_id: self.local_session_id,
            peer_id: None,
            ack_packet_ids: acks,
            remote_session_id: self.remote_session_id,
            message_packet_id: Some(reset_id),
            payload: Vec::new(),
        };
        transport.write_packet(&reply).await?;
        Ok(req.session_id)
    }

    /// Send control-channel bytes (e.g., TLS handshake/application records),
    /// chunking automatically and piggybacking pending ACKs.
    pub async fn send_control(
        &mut self,
        transport: &mut OvpnTransport,
        data: &[u8],
    ) -> Result<Vec<u32>, String> {
        if self.closed {
            return Err("OpenVPN session is closed".into());
        }
        let mut ids = Vec::new();
        let chunks: Vec<&[u8]> = if data.is_empty() {
            vec![&[]]
        } else {
            data.chunks(MAX_CONTROL_CHUNK).collect()
        };
        for chunk in chunks {
            let acks = self.drain_acks();
            let remote_session_id = if acks.is_empty() {
                None
            } else {
                self.remote_session_id
            };
            let msg_id = self.take_next_msg_id();
            let pkt = OvpnPacket {
                opcode: OP_CONTROL_V1,
                key_id: self.key_id,
                session_id: self.local_session_id,
                peer_id: None,
                ack_packet_ids: acks,
                remote_session_id,
                message_packet_id: Some(msg_id),
                payload: chunk.to_vec(),
            };
            transport.write_packet(&pkt).await?;
            ids.push(msg_id);
        }
        Ok(ids)
    }

    /// Flush queued ACKs in a standalone `P_ACK_V1` packet if any are pending.
    pub async fn send_ack(&mut self, transport: &mut OvpnTransport) -> Result<bool, String> {
        let acks = self.drain_acks();
        if acks.is_empty() {
            return Ok(false);
        }
        let pkt = OvpnPacket {
            opcode: OP_ACK_V1,
            key_id: self.key_id,
            session_id: self.local_session_id,
            peer_id: None,
            ack_packet_ids: acks,
            remote_session_id: self.remote_session_id,
            message_packet_id: None,
            payload: Vec::new(),
        };
        transport.write_packet(&pkt).await?;
        Ok(true)
    }

    /// Send a data-channel frame (`P_DATA_V1` or `P_DATA_V2`).
    pub async fn send_data(
        &self,
        transport: &mut OvpnTransport,
        payload: &[u8],
        use_v2: bool,
        peer_id: Option<[u8; 3]>,
    ) -> Result<(), String> {
        if self.closed {
            return Err("OpenVPN session is closed".into());
        }
        let pkt = OvpnPacket {
            opcode: if use_v2 { OP_DATA_V2 } else { OP_DATA_V1 },
            key_id: self.key_id,
            session_id: [0; 8],
            peer_id: if use_v2 {
                Some(peer_id.unwrap_or([0, 0, 0]))
            } else {
                None
            },
            ack_packet_ids: Vec::new(),
            remote_session_id: None,
            message_packet_id: None,
            payload: payload.to_vec(),
        };
        transport.write_packet(&pkt).await
    }

    /// Send the 16-byte OpenVPN ping keepalive payload on the data channel.
    pub async fn send_ping(&self, transport: &mut OvpnTransport) -> Result<(), String> {
        self.send_data(transport, &OPENVPN_PING_PAYLOAD, false, None)
            .await
    }

    /// Receive and classify the next packet from `transport`.
    pub async fn recv_event(&mut self, transport: &mut OvpnTransport) -> Result<OvpnEvent, String> {
        if self.closed {
            return Ok(OvpnEvent::Closed);
        }
        let Some(pkt) = transport.read_packet().await? else {
            self.closed = true;
            return Ok(OvpnEvent::Closed);
        };
        for ack in &pkt.ack_packet_ids {
            self.acked_by_peer.insert(*ack);
        }
        match pkt.opcode {
            OP_ACK_V1 => Ok(OvpnEvent::AckOnly(pkt.ack_packet_ids)),
            OP_CONTROL_V1 | OP_CONTROL_SOFT_RESET_V1 => {
                if let Some(msg_id) = pkt.message_packet_id {
                    if !self.record_incoming_msg_id(msg_id) {
                        return Ok(OvpnEvent::DuplicateControl(msg_id));
                    }
                }
                Ok(OvpnEvent::ControlData(pkt.payload))
            }
            OP_DATA_V1 => {
                if is_ping_payload(&pkt.payload) {
                    self.pings_seen += 1;
                    Ok(OvpnEvent::Ping)
                } else {
                    Ok(OvpnEvent::Data {
                        v2: false,
                        peer_id: None,
                        payload: pkt.payload,
                    })
                }
            }
            OP_DATA_V2 => {
                if is_ping_payload(&pkt.payload) {
                    self.pings_seen += 1;
                    Ok(OvpnEvent::Ping)
                } else {
                    Ok(OvpnEvent::Data {
                        v2: true,
                        peer_id: pkt.peer_id,
                        payload: pkt.payload,
                    })
                }
            }
            other => Err(format!("unexpected OpenVPN opcode {other} in established session")),
        }
    }

    fn take_next_msg_id(&mut self) -> u32 {
        let id = self.next_msg_id;
        self.next_msg_id = self.next_msg_id.wrapping_add(1);
        id
    }

    fn record_incoming_msg_id(&mut self, msg_id: u32) -> bool {
        // Always ACK even duplicates so peer stops retransmitting.
        if self.pending_acks.len() < MAX_ACK_IDS {
            self.pending_acks.push_back(msg_id);
        }
        self.received_msg_ids.insert(msg_id)
    }

    fn drain_acks(&mut self) -> Vec<u32> {
        let take = self.pending_acks.len().min(MAX_ACK_IDS);
        self.pending_acks.drain(..take).collect()
    }
}

/// Create a duplex stream pair suitable for plugging a TLS implementation
/// (`tokio-rustls` / `zero-security`) onto an OpenVPN control channel via
/// [`pump_control_channel`].
pub fn control_channel_pair(buffer_bytes: usize) -> (BoxStream, tokio::io::DuplexStream) {
    let (tls_side, driver_side) = tokio::io::duplex(buffer_bytes);
    (zero_core::boxed(tls_side), driver_side)
}

/// Pump bytes between a TLS control-channel duplex stream and an OpenVPN
/// [`OvpnSessionDriver`] + [`OvpnTransport`], forwarding non-control events
/// (`Data`, `Ping`, `Closed`) to `event_tx`.
pub async fn pump_control_channel(
    driver: &mut OvpnSessionDriver,
    transport: &mut OvpnTransport,
    control_io: tokio::io::DuplexStream,
    event_tx: tokio::sync::mpsc::Sender<OvpnEvent>,
) -> Result<(), String> {
    let (mut ctl_read, mut ctl_write) = tokio::io::split(control_io);
    let mut out_buf = [0u8; MAX_CONTROL_CHUNK];
    loop {
        tokio::select! {
            read_res = ctl_read.read(&mut out_buf) => {
                match read_res {
                    Ok(0) => {
                        let _ = driver.send_ack(transport).await;
                        driver.close();
                        let _ = event_tx.send(OvpnEvent::Closed).await;
                        return Ok(());
                    }
                    Ok(n) => {
                        driver.send_control(transport, &out_buf[..n]).await?;
                    }
                    Err(e) => return Err(format!("OpenVPN control bridge read: {e}")),
                }
            }
            ev_res = driver.recv_event(transport) => {
                match ev_res? {
                    OvpnEvent::ControlData(bytes) => {
                        let _ = driver.send_ack(transport).await;
                        if ctl_write.write_all(&bytes).await.is_err() {
                            driver.close();
                            return Ok(());
                        }
                        let _ = ctl_write.flush().await;
                    }
                    OvpnEvent::DuplicateControl(_) => {
                        let _ = driver.send_ack(transport).await;
                    }
                    OvpnEvent::AckOnly(_) => {}
                    OvpnEvent::Closed => {
                        let _ = ctl_write.shutdown().await;
                        let _ = event_tx.send(OvpnEvent::Closed).await;
                        return Ok(());
                    }
                    other => {
                        if event_tx.send(other).await.is_err() {
                            driver.close();
                            return Ok(());
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_codec_roundtrips_reset_control_ack_and_data() {
        let reset = OvpnPacket {
            opcode: OP_CONTROL_HARD_RESET_CLIENT_V2,
            key_id: 0,
            session_id: [1, 2, 3, 4, 5, 6, 7, 8],
            peer_id: None,
            ack_packet_ids: vec![],
            remote_session_id: None,
            message_packet_id: Some(0),
            payload: vec![],
        };
        let wire = reset.encode().unwrap();
        assert_eq!(OvpnPacket::decode(&wire).unwrap(), reset);

        let ctrl = OvpnPacket {
            opcode: OP_CONTROL_V1,
            key_id: 1,
            session_id: [1; 8],
            peer_id: None,
            ack_packet_ids: vec![0, 1],
            remote_session_id: Some([9; 8]),
            message_packet_id: Some(2),
            payload: b"tls-client-hello".to_vec(),
        };
        let wire = ctrl.encode().unwrap();
        assert_eq!(OvpnPacket::decode(&wire).unwrap(), ctrl);

        let data2 = OvpnPacket {
            opcode: OP_DATA_V2,
            key_id: 0,
            session_id: [0; 8],
            peer_id: Some([0xaa, 0xbb, 0xcc]),
            ack_packet_ids: vec![],
            remote_session_id: None,
            message_packet_id: None,
            payload: OPENVPN_PING_PAYLOAD.to_vec(),
        };
        let wire = data2.encode().unwrap();
        let dec = OvpnPacket::decode(&wire).unwrap();
        assert_eq!(dec, data2);
        assert!(is_ping_payload(&dec.payload));

        assert!(OvpnPacket::decode(&[]).is_err());
        assert!(OvpnPacket::decode(&[OP_DATA_V2 << 3, 1, 2]).is_err());
    }

    #[tokio::test]
    async fn tcp_loopback_hard_reset_control_bridge_data_ping_and_close() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut transport = OvpnTransport::tcp(sock);
            let mut driver = OvpnSessionDriver::new_server([0x22; 8]);
            let peer_sid = driver.server_accept_reset(&mut transport).await.unwrap();
            assert_eq!(peer_sid, [0x11; 8]);

            // Receive ACK of server reset.
            assert!(matches!(
                driver.recv_event(&mut transport).await.unwrap(),
                OvpnEvent::AckOnly(ids) if ids == vec![0]
            ));

            // Receive TLS control bytes from client bridge and reply.
            let msg = driver.recv_event(&mut transport).await.unwrap();
            assert_eq!(msg, OvpnEvent::ControlData(b"tls-hello".to_vec()));
            driver.send_control(&mut transport, b"tls-server").await.unwrap();

            // Receive ping, V2 data, and then clean close.
            assert_eq!(driver.recv_event(&mut transport).await.unwrap(), OvpnEvent::Ping);
            assert_eq!(driver.pings_seen(), 1);
            assert_eq!(
                driver.recv_event(&mut transport).await.unwrap(),
                OvpnEvent::Data {
                    v2: true,
                    peer_id: Some([1, 2, 3]),
                    payload: b"tunnel-pkt".to_vec(),
                }
            );
            assert_eq!(driver.recv_event(&mut transport).await.unwrap(), OvpnEvent::Closed);
        });

        let sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut transport = OvpnTransport::tcp(sock);
        let mut driver = OvpnSessionDriver::new_client([0x11; 8]);
        let srv_sid = driver.client_hard_reset(&mut transport).await.unwrap();
        assert_eq!(srv_sid, [0x22; 8]);
        assert!(driver.is_acked_by_peer(0));

        // Send/recv through the TLS control-channel bridge pair.
        let (mut tls_side, mut driver_side) = control_channel_pair(4096);
        tls_side.write_all(b"tls-hello").await.unwrap();
        let mut buf = [0u8; 32];
        let n = driver_side.read(&mut buf).await.unwrap();
        driver.send_control(&mut transport, &buf[..n]).await.unwrap();

        match driver.recv_event(&mut transport).await.unwrap() {
            OvpnEvent::ControlData(bytes) => {
                driver_side.write_all(&bytes).await.unwrap();
            }
            other => panic!("unexpected {other:?}"),
        }
        let mut reply = [0u8; 10];
        tls_side.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"tls-server");

        driver.send_ping(&mut transport).await.unwrap();
        driver
            .send_data(&mut transport, b"tunnel-pkt", true, Some([1, 2, 3]))
            .await
            .unwrap();
        drop(transport);
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn udp_loopback_reset_ack_and_duplicate_suppression() {
        let srv_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv_sock.local_addr().unwrap();
        let cli_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cli_addr = cli_sock.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let mut transport = OvpnTransport::udp(OvpnUdpTransport::from_socket(srv_sock, cli_addr));
            let mut driver = OvpnSessionDriver::new_server([0xaa; 8]);
            assert_eq!(driver.server_accept_reset(&mut transport).await.unwrap(), [0xbb; 8]);
            let _ = driver.recv_event(&mut transport).await.unwrap(); // ACK
            // Send duplicate control packet manually (msg_id = 1 twice).
            let dup = OvpnPacket {
                opcode: OP_CONTROL_V1,
                key_id: 0,
                session_id: [0xaa; 8],
                peer_id: None,
                ack_packet_ids: vec![],
                remote_session_id: None,
                message_packet_id: Some(1),
                payload: b"once".to_vec(),
            };
            transport.write_packet(&dup).await.unwrap();
            transport.write_packet(&dup).await.unwrap();
        });

        let mut transport = OvpnTransport::udp(OvpnUdpTransport::from_socket(cli_sock, srv_addr));
        let mut driver = OvpnSessionDriver::new_client([0xbb; 8]);
        assert_eq!(driver.client_hard_reset(&mut transport).await.unwrap(), [0xaa; 8]);
        assert_eq!(
            driver.recv_event(&mut transport).await.unwrap(),
            OvpnEvent::ControlData(b"once".to_vec())
        );
        assert_eq!(
            driver.recv_event(&mut transport).await.unwrap(),
            OvpnEvent::DuplicateControl(1)
        );
        srv.await.unwrap();
    }
}

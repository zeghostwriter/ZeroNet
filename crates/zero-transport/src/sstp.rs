//! Clean-room async MS-SSTP-over-TLS transport (`[MS-SSTP]`).
//!
//! Performs the `SSTP_DUPLEX_POST` HTTP/1.1 setup over TLS (with optional
//! custom SNI and host/port override), runs the SSTP control handshake
//! (`CALL_CONNECT_REQUEST` -> `CALL_CONNECT_ACK` -> `CALL_CONNECTED`), handles
//! `ECHO_REQUEST` / `ECHO_RESPONSE` keepalives, and provides framed SSTP data
//! read/write ready to carry PPP frames.

use std::time::Duration;

use bytes::BytesMut;
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zero_core::BoxStream;

pub const SSTP_VERSION: u8 = 0x10;
pub const SSTP_FLAG_CONTROL: u8 = 0x01;
pub const SSTP_HEADER_LEN: usize = 4;
pub const SSTP_MAX_PACKET_LEN: usize = 4095;
pub const SSTP_MAX_DATA_PAYLOAD: usize = SSTP_MAX_PACKET_LEN - SSTP_HEADER_LEN;
pub const SSTP_URI: &str = "/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/";
pub const SSTP_ATTRIB_ENCAPSULATED_PROTOCOL_ID: u8 = 0x01;
pub const SSTP_ATTRIB_STATUS_INFO: u8 = 0x02;
pub const SSTP_ATTRIB_CRYPTO_BINDING: u8 = 0x03;
pub const SSTP_ATTRIB_CRYPTO_BINDING_REQ: u8 = 0x04;
pub const SSTP_ENCAP_PPP: u16 = 0x0001;
pub const SSTP_CERT_HASH_SHA256: u8 = 0x02;
const MAX_HTTP_HEAD: usize = 32 * 1024;
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// MS-SSTP control message types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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
    pub fn from_u16(value: u16) -> Result<Self, String> {
        match value {
            0x0001 => Ok(Self::CallConnectRequest),
            0x0002 => Ok(Self::CallConnectAck),
            0x0003 => Ok(Self::CallConnectNak),
            0x0004 => Ok(Self::CallConnected),
            0x0005 => Ok(Self::CallAbort),
            0x0006 => Ok(Self::CallDisconnect),
            0x0007 => Ok(Self::CallDisconnectAck),
            0x0008 => Ok(Self::EchoRequest),
            0x0009 => Ok(Self::EchoResponse),
            other => Err(format!("unknown SSTP control message type {other:#06x}")),
        }
    }
}

/// Decoded SSTP frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SstpFrame {
    Control {
        msg_type: SstpMessageType,
        attrs: Vec<(u8, Vec<u8>)>,
    },
    Data(Vec<u8>),
}

/// Encode an SSTP control frame with `(attr_id, value)` attributes.
pub fn encode_control_frame(
    msg_type: SstpMessageType,
    attrs: &[(u8, Vec<u8>)],
) -> Result<Vec<u8>, String> {
    let mut body_len = 4usize; // msg_type(2) + num_attrs(2)
    for (_, val) in attrs {
        if val.len() > u16::MAX as usize - 4 {
            return Err("SSTP attribute value is too large".into());
        }
        body_len = body_len
            .checked_add(4 + val.len())
            .ok_or("SSTP frame length overflow")?;
    }
    let total = SSTP_HEADER_LEN
        .checked_add(body_len)
        .ok_or("SSTP frame length overflow")?;
    if total > SSTP_MAX_PACKET_LEN {
        return Err(format!(
            "SSTP control frame length {total} exceeds {SSTP_MAX_PACKET_LEN}"
        ));
    }
    let mut out = Vec::with_capacity(total);
    out.push(SSTP_VERSION);
    out.push(SSTP_FLAG_CONTROL);
    out.extend_from_slice(&(total as u16).to_be_bytes());
    out.extend_from_slice(&(msg_type as u16).to_be_bytes());
    out.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    for (id, val) in attrs {
        let attr_len = (4 + val.len()) as u16;
        out.push(0x00); // reserved
        out.push(*id);
        out.extend_from_slice(&attr_len.to_be_bytes());
        out.extend_from_slice(val);
    }
    Ok(out)
}

/// Encode an SSTP data frame carrying raw PPP bytes.
pub fn encode_data_frame(payload: &[u8]) -> Result<Vec<u8>, String> {
    let total = SSTP_HEADER_LEN + payload.len();
    if total > SSTP_MAX_PACKET_LEN {
        return Err(format!(
            "SSTP data payload {} exceeds max {}",
            payload.len(),
            SSTP_MAX_DATA_PAYLOAD
        ));
    }
    let mut out = Vec::with_capacity(total);
    out.push(SSTP_VERSION);
    out.push(0x00);
    out.extend_from_slice(&(total as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decode a complete SSTP frame (including its 4-byte header).
pub fn decode_frame(bytes: &[u8]) -> Result<SstpFrame, String> {
    if bytes.len() < SSTP_HEADER_LEN {
        return Err("SSTP frame shorter than header".into());
    }
    if bytes[0] != SSTP_VERSION {
        return Err(format!("unsupported SSTP version {:#04x}", bytes[0]));
    }
    let is_control = (bytes[1] & SSTP_FLAG_CONTROL) != 0;
    let total = (u16::from_be_bytes([bytes[2], bytes[3]]) & 0x0fff) as usize;
    if total < SSTP_HEADER_LEN || total > bytes.len() {
        return Err(format!("invalid SSTP frame length {total}"));
    }
    let body = &bytes[SSTP_HEADER_LEN..total];
    if !is_control {
        return Ok(SstpFrame::Data(body.to_vec()));
    }
    if body.len() < 4 {
        return Err("SSTP control frame missing message header".into());
    }
    let msg_type = SstpMessageType::from_u16(u16::from_be_bytes([body[0], body[1]]))?;
    let num_attrs = u16::from_be_bytes([body[2], body[3]]) as usize;
    let mut attrs = Vec::with_capacity(num_attrs);
    let mut offset = 4usize;
    for _ in 0..num_attrs {
        if offset + 4 > body.len() {
            return Err("SSTP control attribute header truncated".into());
        }
        let id = body[offset + 1];
        let attr_len = u16::from_be_bytes([body[offset + 2], body[offset + 3]]) as usize;
        if attr_len < 4 || offset + attr_len > body.len() {
            return Err("SSTP control attribute length invalid".into());
        }
        attrs.push((id, body[offset + 4..offset + attr_len].to_vec()));
        offset += attr_len;
    }
    Ok(SstpFrame::Control { msg_type, attrs })
}

/// Build the 104-byte `CRYPTO_BINDING` attribute value for `CALL_CONNECTED`.
fn build_crypto_binding(
    nonce: &[u8; 32],
    cert_sha256: &[u8; 32],
    hlak: &[u8; 32],
) -> Vec<u8> {
    // 3 reserved + 1 hash mask + 32 nonce + 32 cert hash + 32 compound mac = 100 bytes body
    let mut attr = Vec::with_capacity(100);
    attr.extend_from_slice(&[0x00, 0x00, 0x00, SSTP_CERT_HASH_SHA256]);
    attr.extend_from_slice(nonce);
    attr.extend_from_slice(cert_sha256);
    attr.extend_from_slice(&[0u8; 32]); // zero MAC placeholder during CMK derivation

    // Derive CMK and compute Compound MAC over the CALL_CONNECTED packet payload.
    let hlak_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, hlak);
    let mut cmk_ctx = ring::hmac::Context::with_key(&hlak_key);
    cmk_ctx.update(b"SSTP inner method derived CMK");
    cmk_ctx.update(&[32, 0, 1]);
    let cmk = cmk_ctx.sign();
    let cmk_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, cmk.as_ref());
    let tag = ring::hmac::sign(&cmk_key, &attr);
    attr[68..100].copy_from_slice(tag.as_ref());
    attr
}

/// Configuration for an MS-SSTP-over-TLS client session.
#[derive(Debug, Clone)]
pub struct SstpConfig {
    pub server_host: String,
    pub server_port: u16,
    pub sni: Option<String>,
    pub override_host: Option<String>,
    pub override_port: Option<u16>,
    pub uri: String,
    pub correlation_id: Option<String>,
    pub tls: zero_security::TlsParams,
    pub connect_timeout: Duration,
}

impl SstpConfig {
    pub fn new(server_host: impl Into<String>, server_port: u16) -> Self {
        let host = server_host.into();
        let tls = zero_security::TlsParams::new(host.clone()).with_alpn(&["http/1.1"]);
        Self {
            server_host: host,
            server_port,
            sni: None,
            override_host: None,
            override_port: None,
            uri: SSTP_URI.to_string(),
            correlation_id: None,
            tls,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        }
    }

    pub fn with_sni(mut self, sni: impl Into<String>) -> Self {
        self.sni = Some(sni.into());
        self
    }

    pub fn with_override(mut self, host: impl Into<String>, port: u16) -> Self {
        self.override_host = Some(host.into());
        self.override_port = Some(port);
        self
    }

    pub fn effective_endpoint(&self) -> (&str, u16) {
        let host = self
            .override_host
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.server_host);
        let port = self.override_port.unwrap_or(self.server_port);
        (host, port)
    }

    pub fn effective_sni(&self) -> &str {
        self.sni
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.server_host)
    }
}

/// Established MS-SSTP framed session.
pub struct SstpSession {
    stream: BoxStream,
    read_buf: BytesMut,
    nonce: [u8; 32],
    closed: bool,
}

impl SstpSession {
    /// Dial TCP + TLS, send `SSTP_DUPLEX_POST`, and complete the SSTP control
    /// handshake (`CALL_CONNECT_REQUEST` -> `CALL_CONNECT_ACK` -> `CALL_CONNECTED`).
    pub async fn connect(config: &SstpConfig) -> Result<Self, String> {
        let (dial_host, dial_port) = config.effective_endpoint();
        if dial_host.trim().is_empty() || dial_port == 0 {
            return Err("SSTP endpoint is empty or has port 0".into());
        }
        let sni = config.effective_sni().to_string();
        let mut tls_params = config.tls.clone();
        tls_params.server_name = sni;
        if tls_params.alpn.is_empty() {
            tls_params.alpn = vec![b"http/1.1".to_vec()];
        }

        let attempt = async {
            let tcp = dial_tcp(dial_host, dial_port).await?;
            let tls = zero_security::connect(tcp, &tls_params)
                .await
                .map_err(|e| format!("SSTP TLS handshake: {e}"))?;
            let peer_cert_hash = tls
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|chain| chain.first())
                .map(zero_security::pin::cert_sha256);
            Self::connect_over_stream(
                zero_core::boxed(tls),
                config.effective_sni(),
                config,
                peer_cert_hash,
            )
            .await
        };

        tokio::time::timeout(config.connect_timeout, attempt)
            .await
            .map_err(|_| format!("SSTP connect timed out after {:?}", config.connect_timeout))?
    }

    /// Run the `SSTP_DUPLEX_POST` request and SSTP control handshake on an
    /// already-connected TLS (or loopback) stream.
    pub async fn connect_over_stream(
        mut stream: BoxStream,
        host_header: &str,
        config: &SstpConfig,
        peer_cert_sha256: Option<[u8; 32]>,
    ) -> Result<Self, String> {
        if has_ctl(host_header) || has_ctl(&config.uri) {
            return Err("SSTP host or URI contains invalid control characters".into());
        }
        let corr_id = config
            .correlation_id
            .clone()
            .unwrap_or_else(random_correlation_id);
        let req = format!(
            "SSTP_DUPLEX_POST {} HTTP/1.1\r\n\
             SSTPCORRELATIONID: {{{corr_id}}}\r\n\
             Host: {host_header}\r\n\
             Content-Length: 18446744073709551615\r\n\
             Front-End-Https: 1\r\n\r\n",
            config.uri
        );
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("SSTP HTTP request write: {e}"))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("SSTP HTTP request flush: {e}"))?;

        let (head, leftover) = read_http_head(&mut stream).await?;
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut resp = httparse::Response::new(&mut headers);
        match resp.parse(&head) {
            Ok(httparse::Status::Complete(_)) => {}
            _ => return Err("SSTP malformed HTTP response".into()),
        }
        if resp.code != Some(200) {
            return Err(format!(
                "SSTP_DUPLEX_POST rejected with HTTP {}",
                resp.code.unwrap_or(0)
            ));
        }

        let mut session = Self {
            stream,
            read_buf: leftover,
            nonce: [0u8; 32],
            closed: false,
        };

        // 1. Send CALL_CONNECT_REQUEST with PPP encapsulation.
        let req_frame = encode_control_frame(
            SstpMessageType::CallConnectRequest,
            &[(
                SSTP_ATTRIB_ENCAPSULATED_PROTOCOL_ID,
                SSTP_ENCAP_PPP.to_be_bytes().to_vec(),
            )],
        )?;
        session.write_raw(&req_frame).await?;

        // 2. Receive CALL_CONNECT_ACK (or abort on NAK/unexpected frame).
        let server_nonce = match session.recv_frame().await? {
            SstpFrame::Control {
                msg_type: SstpMessageType::CallConnectAck,
                attrs,
            } => {
                let mut nonce = [0u8; 32];
                for (id, val) in attrs {
                    if id == SSTP_ATTRIB_CRYPTO_BINDING_REQ && val.len() >= 36 {
                        nonce.copy_from_slice(&val[4..36]);
                    }
                }
                nonce
            }
            SstpFrame::Control {
                msg_type: SstpMessageType::CallConnectNak,
                ..
            } => return Err("SSTP server rejected connection with CALL_CONNECT_NAK".into()),
            other => return Err(format!("unexpected SSTP handshake frame: {other:?}")),
        };
        session.nonce = server_nonce;

        // 3. Send CALL_CONNECTED with CRYPTO_BINDING.
        let cert_hash = peer_cert_sha256.unwrap_or([0u8; 32]);
        let binding = build_crypto_binding(&server_nonce, &cert_hash, &[0u8; 32]);
        let connected = encode_control_frame(
            SstpMessageType::CallConnected,
            &[(SSTP_ATTRIB_CRYPTO_BINDING, binding)],
        )?;
        session.write_raw(&connected).await?;

        Ok(session)
    }

    /// Server-side clean-room SSTP acceptor for loopback tests and embedded listeners.
    pub async fn accept_over_stream(mut stream: BoxStream) -> Result<Self, String> {
        let (head, leftover) = read_http_head(&mut stream).await?;
        let text = std::str::from_utf8(&head).map_err(|_| "SSTP HTTP request not UTF-8")?;
        if !text.starts_with("SSTP_DUPLEX_POST ") {
            return Err("expected SSTP_DUPLEX_POST request".into());
        }
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\nServer: Microsoft-HTTPAPI/2.0\r\n\r\n")
            .await
            .map_err(|e| format!("SSTP 200 write: {e}"))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("SSTP 200 flush: {e}"))?;

        let mut session = Self {
            stream,
            read_buf: leftover,
            nonce: [0u8; 32],
            closed: false,
        };
        match session.recv_frame().await? {
            SstpFrame::Control {
                msg_type: SstpMessageType::CallConnectRequest,
                ..
            } => {}
            other => return Err(format!("expected CALL_CONNECT_REQUEST, got {other:?}")),
        }

        let mut nonce = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut nonce);
        session.nonce = nonce;
        let mut req_attr = Vec::with_capacity(36);
        req_attr.extend_from_slice(&[0x00, 0x00, 0x00, SSTP_CERT_HASH_SHA256]);
        req_attr.extend_from_slice(&nonce);
        let ack = encode_control_frame(
            SstpMessageType::CallConnectAck,
            &[(SSTP_ATTRIB_CRYPTO_BINDING_REQ, req_attr)],
        )?;
        session.write_raw(&ack).await?;

        match session.recv_frame().await? {
            SstpFrame::Control {
                msg_type: SstpMessageType::CallConnected,
                ..
            } => {}
            other => return Err(format!("expected CALL_CONNECTED, got {other:?}")),
        }

        Ok(session)
    }

    pub fn nonce(&self) -> &[u8; 32] {
        &self.nonce
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Send one SSTP data frame carrying `payload`.
    pub async fn send_data(&mut self, payload: &[u8]) -> Result<(), String> {
        let frame = encode_data_frame(payload)?;
        self.write_raw(&frame).await
    }

    /// Send an `ECHO_REQUEST` keepalive frame.
    pub async fn send_echo_request(&mut self) -> Result<(), String> {
        let frame = encode_control_frame(SstpMessageType::EchoRequest, &[])?;
        self.write_raw(&frame).await
    }

    /// Send an `ECHO_RESPONSE` keepalive reply frame.
    pub async fn send_echo_response(&mut self) -> Result<(), String> {
        let frame = encode_control_frame(SstpMessageType::EchoResponse, &[])?;
        self.write_raw(&frame).await
    }

    /// Send `CALL_DISCONNECT` and mark the session closed.
    pub async fn disconnect(&mut self) -> Result<(), String> {
        if !self.closed {
            self.closed = true;
            let frame = encode_control_frame(SstpMessageType::CallDisconnect, &[])?;
            self.write_raw(&frame).await?;
            let _ = self.stream.shutdown().await;
        }
        Ok(())
    }

    /// Read and decode the next SSTP frame.
    pub async fn recv_frame(&mut self) -> Result<SstpFrame, String> {
        self.ensure_bytes(SSTP_HEADER_LEN).await?;
        if self.read_buf[0] != SSTP_VERSION {
            return Err(format!("unsupported SSTP version {:#04x}", self.read_buf[0]));
        }
        let total = (u16::from_be_bytes([self.read_buf[2], self.read_buf[3]]) & 0x0fff) as usize;
        if total < SSTP_HEADER_LEN || total > SSTP_MAX_PACKET_LEN {
            return Err(format!("invalid SSTP frame length {total}"));
        }
        self.ensure_bytes(total).await?;
        let raw = self.read_buf.split_to(total);
        decode_frame(&raw)
    }

    /// Read the next data payload, transparently answering `ECHO_REQUEST`
    /// keepalives with `ECHO_RESPONSE` and returning `Ok(None)` on disconnect.
    pub async fn recv_data(&mut self) -> Result<Option<Vec<u8>>, String> {
        loop {
            match self.recv_frame().await {
                Ok(SstpFrame::Data(payload)) => return Ok(Some(payload)),
                Ok(SstpFrame::Control {
                    msg_type: SstpMessageType::EchoRequest,
                    ..
                }) => {
                    self.send_echo_response().await?;
                }
                Ok(SstpFrame::Control {
                    msg_type: SstpMessageType::EchoResponse,
                    ..
                }) => continue,
                Ok(SstpFrame::Control {
                    msg_type: SstpMessageType::CallDisconnect,
                    ..
                }) => {
                    let ack = encode_control_frame(SstpMessageType::CallDisconnectAck, &[])?;
                    let _ = self.write_raw(&ack).await;
                    self.closed = true;
                    return Ok(None);
                }
                Ok(SstpFrame::Control {
                    msg_type: SstpMessageType::CallDisconnectAck | SstpMessageType::CallAbort,
                    ..
                }) => {
                    self.closed = true;
                    return Ok(None);
                }
                Ok(SstpFrame::Control { msg_type, .. }) => {
                    return Err(format!("unexpected SSTP control frame {msg_type:?}"));
                }
                Err(e) if e.contains("closed") && self.closed => return Ok(None),
                Err(e) => return Err(e),
            }
        }
    }

    async fn write_raw(&mut self, bytes: &[u8]) -> Result<(), String> {
        self.stream
            .write_all(bytes)
            .await
            .map_err(|e| format!("SSTP write: {e}"))?;
        self.stream
            .flush()
            .await
            .map_err(|e| format!("SSTP flush: {e}"))
    }

    async fn ensure_bytes(&mut self, want: usize) -> Result<(), String> {
        while self.read_buf.len() < want {
            let mut chunk = [0u8; 2048];
            let n = self
                .stream
                .read(&mut chunk)
                .await
                .map_err(|e| format!("SSTP read: {e}"))?;
            if n == 0 {
                return Err("SSTP peer closed stream".into());
            }
            self.read_buf.extend_from_slice(&chunk[..n]);
        }
        Ok(())
    }
}

async fn dial_tcp(host: &str, port: u16) -> Result<BoxStream, String> {
    let addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("SSTP DNS lookup {host}:{port}: {e}"))?;
    let mut last_err = None;
    for addr in addrs {
        match zero_core::platform::connect_protected(addr).await {
            Ok(tcp) => {
                let _ = tcp.set_nodelay(true);
                return Ok(zero_core::boxed(tcp));
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(format!(
        "SSTP TCP connect {host}:{port} failed: {}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "no resolved addresses".into())
    ))
}

async fn read_http_head(stream: &mut BoxStream) -> Result<(Vec<u8>, BytesMut), String> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    let mut scanned = 0usize;
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("SSTP HTTP read: {e}"))?;
        if n == 0 {
            return Err("SSTP peer closed before HTTP headers".into());
        }
        buf.extend_from_slice(&chunk[..n]);
        let start = scanned.min(buf.len());
        if let Some(rel) = buf[start..].windows(4).position(|w| w == b"\r\n\r\n") {
            let pos = start + rel;
            let leftover = BytesMut::from(&buf[pos + 4..]);
            buf.truncate(pos + 4);
            return Ok((buf, leftover));
        }
        scanned = buf.len().saturating_sub(3);
        if buf.len() > MAX_HTTP_HEAD {
            return Err("SSTP HTTP headers exceed 32 KiB".into());
        }
    }
}

fn has_ctl(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

fn random_correlation_id() -> String {
    let mut b = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut b);
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_CA: &[u8] = include_bytes!("../../zero-runtime/tests/fixtures/loopback-ca.pem");
    const TEST_CERT: &[u8] = include_bytes!("../../zero-runtime/tests/fixtures/loopback-cert.pem");
    const TEST_KEY: &[u8] = include_bytes!("../../zero-runtime/tests/fixtures/loopback-key.pem");

    #[test]
    fn encodes_and_decodes_control_and_data_frames() {
        let ctrl = encode_control_frame(
            SstpMessageType::CallConnectRequest,
            &[(
                SSTP_ATTRIB_ENCAPSULATED_PROTOCOL_ID,
                SSTP_ENCAP_PPP.to_be_bytes().to_vec(),
            )],
        )
        .unwrap();
        match decode_frame(&ctrl).unwrap() {
            SstpFrame::Control { msg_type, attrs } => {
                assert_eq!(msg_type, SstpMessageType::CallConnectRequest);
                assert_eq!(attrs, vec![(SSTP_ATTRIB_ENCAPSULATED_PROTOCOL_ID, vec![0, 1])]);
            }
            other => panic!("unexpected {other:?}"),
        }

        let data = encode_data_frame(b"\xff\x03\x00\x21hello").unwrap();
        assert_eq!(
            decode_frame(&data).unwrap(),
            SstpFrame::Data(b"\xff\x03\x00\x21hello".to_vec())
        );

        assert!(encode_data_frame(&vec![0u8; SSTP_MAX_DATA_PAYLOAD + 1]).is_err());
        assert!(decode_frame(&[0x99, 0x00, 0x00, 0x04]).is_err());
        assert!(decode_frame(&[0x10, 0x01, 0x00, 0x05, 0x00]).is_err());
    }

    #[tokio::test]
    async fn sstp_tls_loopback_handshake_echo_data_and_disconnect() {
        let server_cfg = zero_security::server::server_config(
            TEST_CERT,
            TEST_KEY,
            &["http/1.1".into()],
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (sni_tx, sni_rx) = tokio::sync::oneshot::channel();

        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = zero_security::server::accept(tcp, server_cfg).await.unwrap();
            let _ = sni_tx.send(tls.get_ref().1.server_name().map(str::to_string));

            let mut s = SstpSession::accept_over_stream(zero_core::boxed(tls))
                .await
                .unwrap();
            // Send ECHO_REQUEST before data; client recv_data must answer automatically.
            s.send_echo_request().await.unwrap();
            s.send_data(b"srv-to-cli-ppp").await.unwrap();

            // Verify client answered our ECHO_REQUEST.
            assert!(matches!(
                s.recv_frame().await.unwrap(),
                SstpFrame::Control {
                    msg_type: SstpMessageType::EchoResponse,
                    ..
                }
            ));
            assert_eq!(s.recv_data().await.unwrap().as_deref(), Some(&b"cli-to-srv-ppp"[..]));
            assert_eq!(s.recv_data().await.unwrap(), None);
        });

        let mut cfg = SstpConfig::new("sstp.example", 443)
            .with_sni("zray.test")
            .with_override("127.0.0.1", addr.port());
        cfg.tls = zero_security::TlsParams::new("unused")
            .with_alpn(&["http/1.1"])
            .with_extra_roots(vec![TEST_CA.to_vec()]);

        let mut client = SstpSession::connect(&cfg).await.unwrap();
        assert_eq!(sni_rx.await.unwrap().as_deref(), Some("zray.test"));
        assert_eq!(
            client.recv_data().await.unwrap().as_deref(),
            Some(&b"srv-to-cli-ppp"[..])
        );
        client.send_data(b"cli-to-srv-ppp").await.unwrap();
        client.disconnect().await.unwrap();
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn sstp_rejects_call_connect_nak() {
        let (a, mut b) = tokio::io::duplex(2048);
        let srv = tokio::spawn(async move {
            let mut req = [0u8; 512];
            let _ = b.read(&mut req).await.unwrap();
            b.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            let mut frame = [0u8; 16];
            let _ = b.read(&mut frame).await.unwrap();
            let nak = encode_control_frame(SstpMessageType::CallConnectNak, &[]).unwrap();
            b.write_all(&nak).await.unwrap();
        });
        let cfg = SstpConfig::new("sstp.example", 443);
        assert!(SstpSession::connect_over_stream(zero_core::boxed(a), "sstp.example", &cfg, None)
            .await
            .is_err());
        srv.await.unwrap();
    }
}

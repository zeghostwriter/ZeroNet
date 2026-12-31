//! Hysteria2 TCP-over-QUIC control and stream framing.
//!
//! This module owns the QUIC carrier and the small HTTP/3 authentication
//! exchange. The runtime supplies routing after the target is announced.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http::Request;
use tokio::io::duplex;
use tokio::time::{timeout, Duration};
use zero_core::{boxed, BoxStream, Destination};

use crate::quic_shape::QuicShape;

const TCP_REQUEST: u64 = 0x401;
const UDP_SESSION_HEADER: usize = 8;
const AUTH_URI: &str = "https://hysteria/auth";
const AUTH_STATUS: u16 = 233;

fn encode_varint(value: u64) -> Result<Vec<u8>, String> {
    if value < (1 << 6) {
        Ok(vec![value as u8])
    } else if value < (1 << 14) {
        let mut bytes = (value as u16).to_be_bytes();
        bytes[0] |= 0x40;
        Ok(bytes.to_vec())
    } else if value < (1 << 30) {
        let mut bytes = (value as u32).to_be_bytes();
        bytes[0] |= 0x80;
        Ok(bytes.to_vec())
    } else if value < (1 << 62) {
        let mut bytes = value.to_be_bytes();
        bytes[0] |= 0xc0;
        Ok(bytes.to_vec())
    } else {
        Err("Hysteria2 varint is too large".into())
    }
}

async fn read_byte(stream: &mut h3_quinn::quinn::RecvStream) -> Result<u8, String> {
    let mut byte = [0u8; 1];
    match stream.read(&mut byte).await {
        Ok(Some(1)) => Ok(byte[0]),
        Ok(Some(_)) => Err("Hysteria2 QUIC read returned an invalid length".into()),
        Ok(None) => Err("Hysteria2 stream ended while reading a varint".into()),
        Err(error) => Err(format!("Hysteria2 QUIC read: {error}")),
    }
}

async fn read_varint(stream: &mut h3_quinn::quinn::RecvStream) -> Result<u64, String> {
    let first = read_byte(stream).await?;
    let width = 1usize << (first >> 6);
    let mut value = (first & 0x3f) as u64;
    for _ in 1..width {
        value = (value << 8) | read_byte(stream).await? as u64;
    }
    Ok(value)
}

fn target_text(destination: &Destination) -> String {
    destination.authority()
}

pub fn encode_udp_datagram(
    session_id: u32,
    packet_id: u16,
    destination: &Destination,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    if destination.network != zero_core::Network::Udp {
        return Err("Hysteria2 UDP framing requires a UDP destination".into());
    }
    let address = target_text(destination);
    if address.len() > 2048 {
        return Err("Hysteria2 UDP target authority is too long".into());
    }
    let address_len = encode_varint(address.len() as u64)?;
    let mut output =
        Vec::with_capacity(UDP_SESSION_HEADER + address_len.len() + address.len() + payload.len());
    output.extend_from_slice(&session_id.to_be_bytes());
    output.extend_from_slice(&packet_id.to_be_bytes());
    output.extend_from_slice(&[0, 1]);
    output.extend_from_slice(&address_len);
    output.extend_from_slice(address.as_bytes());
    output.extend_from_slice(payload);
    Ok(output)
}

fn decode_udp_datagram(bytes: &[u8]) -> Result<(u32, u16, Destination, Vec<u8>), String> {
    if bytes.len() < UDP_SESSION_HEADER {
        return Err("Hysteria2 UDP datagram is too short".into());
    }
    let session_id = u32::from_be_bytes(bytes[..4].try_into().unwrap());
    let packet_id = u16::from_be_bytes(bytes[4..6].try_into().unwrap());
    let fragment_id = bytes[6];
    let fragment_count = bytes[7];
    if fragment_count == 0 || fragment_id >= fragment_count {
        return Err("Hysteria2 UDP fragment header is invalid".into());
    }
    if fragment_count != 1 {
        return Err("fragmented Hysteria2 UDP responses need a session reassembler".into());
    }
    let body = &bytes[UDP_SESSION_HEADER..];
    let (address_len, address_offset) = decode_varint_slice(body)?;
    // Offsets are relative to `body`. The bound check used to compare a
    // body-relative end against the length of the whole datagram, so an
    // address length reaching into the last eight bytes passed the check and
    // then panicked on the slice — from a single hostile datagram.
    let address_end = usize::try_from(address_len)
        .ok()
        .and_then(|len| address_offset.checked_add(len))
        .ok_or_else(|| "Hysteria2 UDP address length overflow".to_string())?;
    let address = body
        .get(address_offset..address_end)
        .ok_or_else(|| "Hysteria2 UDP address is truncated".to_string())?;
    let address = std::str::from_utf8(address).map_err(|_| "Hysteria2 UDP address is not UTF-8")?;
    let destination = Destination::parse(address, zero_core::Network::Udp)
        .ok_or_else(|| "Hysteria2 UDP address is invalid".to_string())?;
    Ok((
        session_id,
        packet_id,
        destination,
        body[address_end..].to_vec(),
    ))
}

fn decode_varint_slice(bytes: &[u8]) -> Result<(u64, usize), String> {
    let first = *bytes
        .first()
        .ok_or_else(|| "Hysteria2 UDP address length is missing".to_string())?;
    let width = 1usize << (first >> 6);
    if bytes.len() < width {
        return Err("Hysteria2 UDP address length is truncated".into());
    }
    let mut value = (first & 0x3f) as u64;
    for byte in &bytes[1..width] {
        value = (value << 8) | *byte as u64;
    }
    Ok((value, width))
}

/// The pooled, authenticated connection to a Hysteria2 server (see
/// [`crate::quic_pool`]).
async fn pooled(
    addrs: &[SocketAddr],
    tls: &zero_security::TlsParams,
    password: &str,
    shape: &QuicShape,
) -> Result<(String, std::sync::Arc<crate::quic_pool::Pooled>), String> {
    // A wrong or missing obfuscation password, another hop plan or other QUIC
    // limits make a different connection as far as the pool goes, so the
    // shape is part of the key.
    let mut secret = password.as_bytes().to_vec();
    secret.extend_from_slice(b"\0");
    secret.extend_from_slice(shape.key_text().as_bytes());
    let key = crate::quic_pool::key("hysteria2", addrs, tls, &secret);
    let pooled =
        crate::quic_pool::get(&key, || connect_resumed(addrs, tls, password, shape)).await?;
    Ok((key, pooled))
}

/// Connect and authenticate, in 0-RTT when a session ticket from an earlier
/// connection allows it: the QUIC handshake and the HTTP/3 authentication
/// then share the first flight, and the connection is usable one round trip
/// sooner. A server that rejects the early data costs one more attempt, in
/// ordinary 1-RTT.
async fn connect_resumed(
    addrs: &[SocketAddr],
    tls: &zero_security::TlsParams,
    password: &str,
    shape: &QuicShape,
) -> Result<
    (
        h3_quinn::quinn::Endpoint,
        h3_quinn::quinn::Connection,
        Option<Arc<QuicShape>>,
    ),
    String,
> {
    let dialed = match connect_authenticated_with(addrs, tls, password, shape, true).await {
        Err(error) if error.contains(ZERO_RTT_REJECTED) => {
            tracing::debug!(%error, "Hysteria2 0-RTT rejected; reconnecting in 1-RTT");
            connect_authenticated_with(addrs, tls, password, shape, false).await
        }
        other => other,
    }?;
    Ok((dialed.0, dialed.1, Some(Arc::new(shape.clone()))))
}

/// Marker in the error of an attempt whose early data the server refused.
const ZERO_RTT_REJECTED: &str = "0-RTT rejected";

static ZERO_RTT_ACCEPTED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Connections that were set up in 0-RTT and whose early data the server
/// took, since the process started (for tests and diagnostics).
pub fn zero_rtt_accepted() -> usize {
    ZERO_RTT_ACCEPTED.load(std::sync::atomic::Ordering::Relaxed)
}

async fn connect_authenticated_with(
    addrs: &[SocketAddr],
    tls: &zero_security::TlsParams,
    password: &str,
    shape: &QuicShape,
    early: bool,
) -> Result<(h3_quinn::quinn::Endpoint, h3_quinn::quinn::Connection), String> {
    if addrs.is_empty() {
        return Err("Hysteria2 has no resolved endpoint".into());
    }
    let mut tls = tls.clone();
    tls.alpn = vec![b"h3".to_vec()];
    let rustls = zero_security::try_client_config(&tls)
        .map_err(|error| format!("Hysteria2 TLS configuration: {error}"))?;
    // The cached configuration shares its session store with every clone,
    // so a ticket from one connection resumes the next.
    let mut rustls = (*rustls).clone();
    rustls.enable_early_data = early;
    let crypto = h3_quinn::quinn::crypto::rustls::QuicClientConfig::try_from(rustls)
        .map_err(|error| format!("Hysteria2 TLS configuration: {error}"))?;
    let mut client_config = h3_quinn::quinn::ClientConfig::new(Arc::new(crypto));
    let (transport, congestion) = shape.transport(CLIENT_IDLE_TIMEOUT, Some(CLIENT_KEEP_ALIVE));
    client_config.transport_config(Arc::new(transport));
    let bind: SocketAddr = if addrs.first().is_some_and(SocketAddr::is_ipv6) {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
    };
    let mut endpoint = if shape.salamander.is_some() || shape.hop.is_some() {
        // The first address is the one the connection is named for, so it is
        // the one a hop plan moves the port of.
        shape.open_socket(addrs[0]).and_then(|socket| {
            h3_quinn::quinn::Endpoint::new_with_abstract_socket(
                h3_quinn::quinn::EndpointConfig::default(),
                None,
                socket,
                Arc::new(h3_quinn::quinn::TokioRuntime),
            )
        })
    } else {
        crate::relay::protected_client_endpoint(bind)
    }
    .map_err(|error| format!("Hysteria2 endpoint: {error}"))?;
    endpoint.set_default_client_config(client_config);
    let mut last_error = None;
    let mut connection = None;
    // Resolves to whether the server took the early data, when there was any.
    let mut zero_rtt = None;
    let local_v6 = endpoint.local_addr().ok().map(|address| address.is_ipv6());
    for address in addrs {
        if local_v6.is_some_and(|v6| v6 != address.is_ipv6()) {
            continue;
        }
        match endpoint.connect(*address, &tls.server_name) {
            Ok(connecting) => {
                if early {
                    match connecting.into_0rtt() {
                        Ok((value, accepted)) => {
                            zero_rtt = Some(accepted);
                            connection = Some(value);
                            break;
                        }
                        // No ticket (yet): an ordinary handshake.
                        Err(connecting) => {
                            match tokio::time::timeout(
                                crate::relay::QUIC_HANDSHAKE_TIMEOUT,
                                connecting,
                            )
                            .await
                            {
                                Ok(Ok(value)) => {
                                    connection = Some(value);
                                    break;
                                }
                                Ok(Err(error)) => last_error = Some(error.to_string()),
                                Err(_) => {
                                    last_error =
                                        Some("handshake timed out".to_string())
                                }
                            }
                        }
                    }
                } else {
                    match tokio::time::timeout(crate::relay::QUIC_HANDSHAKE_TIMEOUT, connecting)
                        .await
                    {
                        Ok(Ok(value)) => {
                            connection = Some(value);
                            break;
                        }
                        Ok(Err(error)) => last_error = Some(error.to_string()),
                        Err(_) => last_error = Some("handshake timed out".to_string()),
                    }
                }
            }
            Err(error) => last_error = Some(error.to_string()),
        }
    }
    let connection = connection.ok_or_else(|| {
        format!(
            "Hysteria2 QUIC connect failed: {}",
            last_error.unwrap_or_else(|| "no candidate succeeded".into())
        )
    })?;
    // Authentication is a request/response over the new connection. A stale
    // 0-RTT ticket to a dead server otherwise sits here until the outer setup
    // deadline, turning a fast failure into a 30 s stall.
    let result = tokio::time::timeout(
        crate::relay::QUIC_HANDSHAKE_TIMEOUT * 2,
        authenticate_client(&connection, password, shape),
    )
    .await
    .map_err(|_| "Hysteria2 authentication timed out".to_string())?;
    if let Some(accepted) = zero_rtt {
        // The authentication went out as early data; it only counts if the
        // server took it. Rejected, the streams it used are gone.
        let accepted = tokio::time::timeout(
            crate::relay::QUIC_HANDSHAKE_TIMEOUT,
            accepted,
        )
        .await
        .unwrap_or(false);
        if !accepted {
            connection.close(0u32.into(), b"0-RTT rejected");
            return Err(format!("Hysteria2 {ZERO_RTT_REJECTED}"));
        }
        ZERO_RTT_ACCEPTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    let peer_receive = result?;
    // Both ends have said what they can take: send at the smaller of the
    // rates, or stay with the carrier's own controller.
    if let Some(handle) = congestion {
        let rate = shape.brutal_rate(peer_receive);
        tracing::debug!(rate, "Hysteria2 sending rate");
        handle.set_rate(rate);
    }
    Ok((endpoint, connection))
}

/// The HTTP/3 authentication exchange on a fresh connection.
async fn authenticate_client(
    connection: &h3_quinn::quinn::Connection,
    password: &str,
    shape: &QuicShape,
) -> Result<Option<u64>, String> {
    let (mut driver, mut requests) = h3::client::new(h3_quinn::Connection::new(connection.clone()))
        .await
        .map_err(|error| format!("Hysteria2 HTTP/3 setup: {error}"))?;
    let driver_hold = connection.clone();
    tokio::spawn(async move {
        let _ = driver.wait_idle().await;
        // Continuing to own `driver` past the idle point is the whole purpose
        // of this task. HTTP/3 goes idle as soon as the auth exchange ends, and
        // dropping the driver there shuts down the QUIC connection — the same
        // connection the proxied streams are about to use. Hold it until the
        // connection itself is finished.
        driver_hold.closed().await;
    });
    let request = Request::builder()
        .method("POST")
        .uri(AUTH_URI)
        .header("hysteria-auth", password)
        // The rate this end wants to receive at (0: no preference), and
        // padding, so the request is not the same size every time.
        .header(
            "hysteria-cc-rx",
            shape.params.down_bytes_per_sec.to_string(),
        )
        .header("hysteria-padding", padding_text())
        .body(())
        .map_err(|error| format!("Hysteria2 auth request: {error}"))?;
    let mut request_stream = requests
        .send_request(request)
        .await
        .map_err(|error| format!("Hysteria2 auth request: {error}"))?;
    request_stream
        .finish()
        .await
        .map_err(|error| format!("Hysteria2 auth finish: {error}"))?;
    let response = request_stream
        .recv_response()
        .await
        .map_err(|error| format!("Hysteria2 auth response: {error}"))?;
    if response.status() != http::StatusCode::from_u16(AUTH_STATUS).unwrap() {
        return Err(format!(
            "Hysteria2 authentication rejected: {}",
            response.status()
        ));
    }
    // The rate the server wants to receive at: a number, or "auto" when it
    // leaves the choice to the sender.
    let peer_receive = response
        .headers()
        .get("hysteria-cc-rx")
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.trim().parse::<u64>().ok());
    while request_stream
        .recv_data()
        .await
        .map_err(|error| format!("Hysteria2 auth response body: {error}"))?
        .is_some()
    {}

    // Hold the HTTP/3 request handle for as long as the QUIC connection lives.
    // Dropping the last `SendRequest` makes h3 shut the connection down, which
    // would take the proxied streams with it the instant authentication
    // succeeded.
    let held = connection.clone();
    tokio::spawn(async move {
        let _requests = requests;
        held.closed().await;
    });
    Ok(peer_receive)
}

/// Random printable text of 64 to 512 bytes, for the `Hysteria-Padding`
/// header.
fn padding_text() -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let length = rng.gen_range(64..=512);
    (0..length)
        .map(|_| char::from(rng.gen_range(b'a'..=b'z')))
        .collect()
}

/// Send one Hysteria2 UDP datagram and wait for the matching response.
///
/// The QUIC connection is intentionally scoped to this exchange until the
/// runtime gains a per-outbound UDP session pool. The wire format still uses
/// the real session/packet/fragment header, so it interoperates with a peer
/// that accepts independent authenticated datagrams.
pub async fn exchange_udp(
    addrs: &[SocketAddr],
    tls: &zero_security::TlsParams,
    password: &str,
    shape: &QuicShape,
    destination: &Destination,
    payload: &[u8],
) -> Result<(Destination, Vec<u8>), String> {
    let mut last = String::new();
    // Once more on a fresh connection if the pooled one turns out dead.
    for attempt in 0..2 {
        let (key, pooled) = pooled(addrs, tls, password, shape).await?;
        match exchange_on(&pooled, destination, payload).await {
            Ok(response) => return Ok(response),
            Err((error, retry)) => {
                if retry && attempt == 0 {
                    crate::quic_pool::evict(&key, &pooled);
                    last = error;
                    continue;
                }
                return Err(error);
            }
        }
    }
    Err(last)
}

/// The session a Hysteria2 UDP datagram belongs to.
fn udp_session(datagram: &[u8]) -> Option<u32> {
    datagram
        .get(..4)
        .map(|id| u32::from_be_bytes(id.try_into().unwrap()))
}

/// One datagram exchange on a pooled connection. The error says whether a
/// fresh connection is worth trying (the connection itself failed).
async fn exchange_on(
    pooled: &std::sync::Arc<crate::quic_pool::Pooled>,
    destination: &Destination,
    payload: &[u8],
) -> Result<(Destination, Vec<u8>), (String, bool)> {
    let connection = &pooled.connection;
    let max_size = connection.max_datagram_size().ok_or_else(|| {
        (
            "Hysteria2 peer does not support QUIC datagrams".to_string(),
            false,
        )
    })?;
    let session_id = rand::random::<u32>();
    let packet_id = rand::random::<u16>();
    let datagram =
        encode_udp_datagram(session_id, packet_id, destination, payload).map_err(|e| (e, false))?;
    if datagram.len() > max_size {
        return Err((
            "Hysteria2 UDP payload exceeds the negotiated datagram size".into(),
            false,
        ));
    }
    let mut registration = pooled.register(session_id, udp_session);
    connection
        .send_datagram(Bytes::from(datagram))
        .map_err(|error| (format!("Hysteria2 UDP send: {error}"), true))?;
    timeout(Duration::from_secs(5), async {
        while let Some(response) = registration.receiver.recv().await {
            if let Ok((sid, _, destination, payload)) = decode_udp_datagram(&response) {
                if sid == session_id {
                    return Ok((destination, payload));
                }
            }
        }
        Err((
            "Hysteria2 connection closed before the UDP response".to_string(),
            true,
        ))
    })
    .await
    .map_err(|_| ("Hysteria2 UDP response timed out".to_string(), false))?
}

/// Open one authenticated Hysteria2 TCP stream.
pub async fn connect(
    addrs: &[SocketAddr],
    tls: &zero_security::TlsParams,
    password: &str,
    shape: &QuicShape,
    destination: &Destination,
) -> Result<BoxStream, String> {
    if destination.network != zero_core::Network::Tcp {
        return Err("Hysteria2 TCP connect received a non-TCP destination".into());
    }
    // One implementation of the authenticated handshake, shared with the UDP
    // path. It was duplicated here, which is how a fix to one of them left the
    // other broken.
    // A stream on the server's pooled connection; a fresh connection when
    // the pooled one has died since it was last used.
    let mut opened = None;
    for attempt in 0..2 {
        let (key, pooled) = pooled(addrs, tls, password, shape).await?;
        match pooled.connection.open_bi().await {
            Ok(pair) => {
                opened = Some((pooled.stream_guard(), pair));
                break;
            }
            Err(error) if attempt == 0 => {
                tracing::debug!(%error, "Hysteria2 pooled connection is gone; dialling anew");
                crate::quic_pool::evict(&key, &pooled);
            }
            Err(error) => return Err(format!("Hysteria2 TCP stream: {error}")),
        }
    }
    let (guard, (mut send, mut recv)) = opened.ok_or("Hysteria2 TCP stream: no connection")?;
    let target = target_text(destination);
    let target = target.as_bytes();
    if target.len() > 2048 {
        return Err("Hysteria2 target authority is too long".into());
    }
    let mut header = encode_varint(TCP_REQUEST)?;
    header.extend_from_slice(&encode_varint(target.len() as u64)?);
    header.extend_from_slice(target);
    header.extend_from_slice(&encode_varint(0)?);
    // A pooled connection can be silently dead (NAT rebind, network change)
    // while `open_bi` still succeeds locally. Bound the request/status
    // exchange so the caller fails in seconds and re-dials, instead of waiting
    // for the runtime's 30 s setup deadline.
    let exchange = async {
        send.write_all(&header)
            .await
            .map_err(|error| format!("Hysteria2 TCP request: {error}"))?;
        let status = read_byte(&mut recv).await?;
        let message_len = read_varint(&mut recv).await?;
        if message_len > 4096 {
            return Err("Hysteria2 response message is too large".to_string());
        }
        let mut message = vec![0u8; message_len as usize];
        recv.read_exact(&mut message)
            .await
            .map_err(|error| format!("Hysteria2 response message: {error}"))?;
        Ok::<_, String>((status, message))
    };
    let (status, message) = tokio::time::timeout(
        crate::relay::QUIC_HANDSHAKE_TIMEOUT,
        exchange,
    )
    .await
    .map_err(|_| "Hysteria2 TCP request timed out".to_string())??;
    let padding_len = read_varint(&mut recv).await?;
    if padding_len > 4096 {
        return Err("Hysteria2 response padding is too large".into());
    }
    let mut padding = vec![0u8; padding_len as usize];
    recv.read_exact(&mut padding)
        .await
        .map_err(|error| format!("Hysteria2 response padding: {error}"))?;
    if status != 0 {
        return Err(format!(
            "Hysteria2 TCP request rejected: {}",
            String::from_utf8_lossy(&message)
        ));
    }
    let (app, worker) = duplex(128 * 1024);
    tokio::spawn(async move {
        crate::relay::bridge_quic_stream(worker, send, recv, "Hysteria2").await;
        // The connection stays in the pool for the next stream.
        drop(guard);
    });
    Ok(boxed(app))
}

/// A proxy stream or datagram, with the password its connection logged in
/// with: the server checks that it is still a valid one, since a connection
/// outlives any change to the accounts.
pub enum Accepted {
    Tcp {
        stream: BoxStream,
        destination: Destination,
        peer: SocketAddr,
        password: Arc<str>,
    },
    Udp {
        connection: h3_quinn::quinn::Connection,
        session_id: u32,
        packet_id: u16,
        destination: Destination,
        payload: Vec<u8>,
        peer: SocketAddr,
        password: Arc<str>,
    },
}

/// Client keep-alive; the Hysteria2 reference client uses 10 s.
const CLIENT_KEEP_ALIVE: Duration = Duration::from_secs(10);
/// Client idle timeout.
const CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Bound on the QUIC handshake plus HTTP/3 authentication of one connection.
const SERVER_AUTH_TIMEOUT: Duration = Duration::from_secs(10);
/// Bound on reading one TCP request header once its stream is open.
const SERVER_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Accepted streams and datagrams queued for the runtime.
const ACCEPT_QUEUE: usize = 64;

/// Accepts Hysteria2 connections and yields every proxy stream and UDP
/// datagram they carry.
///
/// Each QUIC connection is handshaken, authenticated and served on its own
/// task. The previous free `accept` function did all of that inline and only
/// ever took the *first* stream or datagram of a connection: one client that
/// completed the QUIC handshake and then went quiet stalled the whole
/// inbound (there was no timeout), and a spec-conforming client multiplexing
/// several streams over one connection had all but the first ignored.
pub struct Acceptor {
    masquerade: Option<Arc<crate::masquerade::Masquerade>>,
    endpoint: h3_quinn::quinn::Endpoint,
    accepted: tokio::sync::mpsc::Receiver<Result<Accepted, String>>,
    sender: tokio::sync::mpsc::Sender<Result<Accepted, String>>,
}

/// Wrap a bound UDP socket with optional Salamander obfuscation/de-obfuscation
/// and construct a QUIC server endpoint for Hysteria2 inbounds.
pub fn wrap_server_socket(
    socket: std::net::UdpSocket,
    server_config: h3_quinn::quinn::ServerConfig,
    salamander: Option<&crate::salamander::Salamander>,
) -> std::io::Result<h3_quinn::quinn::Endpoint> {
    use h3_quinn::quinn::Runtime;
    let mut wrapped = h3_quinn::quinn::TokioRuntime.wrap_udp_socket(socket)?;
    if let Some(salamander) = salamander {
        wrapped = crate::salamander::ObfuscatedSocket::wrap(wrapped, salamander.clone());
    }
    h3_quinn::quinn::Endpoint::new_with_abstract_socket(
        h3_quinn::quinn::EndpointConfig::default(),
        Some(server_config),
        wrapped,
        Arc::new(h3_quinn::quinn::TokioRuntime),
    )
}

/// Bind a UDP socket on `bind` and return a Hysteria2 server QUIC endpoint,
/// optionally wrapping every inbound/outbound UDP datagram with Salamander.
pub fn bind_server_endpoint(
    bind: SocketAddr,
    server_config: h3_quinn::quinn::ServerConfig,
    salamander: Option<&crate::salamander::Salamander>,
) -> std::io::Result<h3_quinn::quinn::Endpoint> {
    let socket = std::net::UdpSocket::bind(bind)?;
    zero_core::platform::protect_socket(&socket)?;
    wrap_server_socket(socket, server_config, salamander)
}

impl Acceptor {
    pub fn new(endpoint: h3_quinn::quinn::Endpoint) -> Self {
        let (sender, accepted) = tokio::sync::mpsc::channel(ACCEPT_QUEUE);
        Self {
            masquerade: None,
            endpoint,
            accepted,
            sender,
        }
    }

    /// Bind a Hysteria2 inbound endpoint directly with optional Salamander
    /// UDP obfuscation/de-obfuscation.
    pub fn bind(
        bind: SocketAddr,
        server_config: h3_quinn::quinn::ServerConfig,
        salamander: Option<&crate::salamander::Salamander>,
    ) -> std::io::Result<Self> {
        let endpoint = bind_server_endpoint(bind, server_config, salamander)?;
        Ok(Self::new(endpoint))
    }

    /// Answer visitors who are not Hysteria2 clients as the website
    /// `masquerade` describes, instead of with a bare 404.
    pub fn with_masquerade(mut self, masquerade: crate::masquerade::Masquerade) -> Self {
        self.masquerade = Some(Arc::new(masquerade));
        self
    }

    /// Wait for the next proxy stream or datagram. `Err` reports one rejected
    /// connection or request and is not fatal; `Ok(None)` means the endpoint
    /// closed. `passwords` applies to connections accepted from this call on;
    /// it is shared, not copied, so a caller keeps one per configuration.
    pub async fn accept(
        &mut self,
        passwords: &Arc<[Box<str>]>,
    ) -> Result<Option<Accepted>, String> {
        loop {
            tokio::select! {
                biased;
                item = self.accepted.recv() => {
                    // `self.sender` keeps the channel open, so `None` cannot
                    // happen; treat it as a closed endpoint regardless.
                    return match item {
                        Some(item) => item.map(Some),
                        None => Ok(None),
                    };
                }
                incoming = self.endpoint.accept() => {
                    let Some(incoming) = incoming else {
                        return Ok(None);
                    };
                    tokio::spawn(serve_connection(
                        incoming,
                        Arc::clone(passwords),
                        self.masquerade.clone(),
                        self.sender.clone(),
                    ));
                }
            }
        }
    }
}

async fn serve_connection(
    incoming: h3_quinn::quinn::Incoming,
    passwords: Arc<[Box<str>]>,
    masquerade: Option<Arc<crate::masquerade::Masquerade>>,
    out: tokio::sync::mpsc::Sender<Result<Accepted, String>>,
) {
    let authenticated = timeout(
        SERVER_AUTH_TIMEOUT,
        authenticate_connection(incoming, &passwords, masquerade),
    )
    .await
    .unwrap_or_else(|_| Err("Hysteria2 handshake or authentication timed out".into()));
    let (connection, password) = match authenticated {
        Ok(authenticated) => authenticated,
        Err(error) => {
            let _ = out.send(Err(error)).await;
            return;
        }
    };
    let peer = connection.remote_address();
    loop {
        tokio::select! {
            result = connection.accept_bi() => {
                let Ok((send, recv)) = result else {
                    // The connection is closed or lost; its streams are done.
                    return;
                };
                let out = out.clone();
                let password = Arc::clone(&password);
                tokio::spawn(async move {
                    let accepted = timeout(
                        SERVER_REQUEST_TIMEOUT,
                        accept_tcp_stream(send, recv, peer, password),
                    )
                    .await
                    .unwrap_or_else(|_| Err("Hysteria2 TCP request timed out".into()));
                    let _ = out.send(accepted).await;
                });
            }
            result = connection.read_datagram() => {
                let Ok(data) = result else {
                    return;
                };
                let accepted = decode_udp_datagram(&data).map(
                    |(session_id, packet_id, destination, payload)| Accepted::Udp {
                        connection: connection.clone(),
                        session_id,
                        packet_id,
                        destination,
                        payload,
                        peer,
                        password: Arc::clone(&password),
                    },
                );
                if out.send(accepted).await.is_err() {
                    return;
                }
            }
            () = out.closed() => {
                connection.close(0u32.into(), b"server stopped");
                return;
            }
        }
    }
}

/// Complete the QUIC handshake and the HTTP/3 authentication exchange.
async fn authenticate_connection(
    incoming: h3_quinn::quinn::Incoming,
    passwords: &[Box<str>],
    masquerade: Option<Arc<crate::masquerade::Masquerade>>,
) -> Result<(h3_quinn::quinn::Connection, Arc<str>), String> {
    let connection = incoming
        .await
        .map_err(|error| format!("Hysteria2 QUIC handshake: {error}"))?;
    let h3_connection = h3_quinn::Connection::new(connection.clone());
    let mut h3_conn: h3::server::Connection<h3_quinn::Connection, Bytes> =
        h3::server::Connection::new(h3_connection)
            .await
            .map_err(|error| format!("Hysteria2 HTTP/3 setup: {error}"))?;
    let resolver = h3_conn
        .accept()
        .await
        .map_err(|error| format!("Hysteria2 auth accept: {error}"))?
        .ok_or_else(|| "Hysteria2 auth stream ended".to_string())?;
    let (request, mut stream) = resolver
        .resolve_request()
        .await
        .map_err(|error| format!("Hysteria2 auth request: {error}"))?;
    let matched: Option<Arc<str>> = (request.method() == http::Method::POST
        && request.uri() == AUTH_URI)
        .then(|| {
            request
                .headers()
                .get("hysteria-auth")
                .and_then(|value| value.to_str().ok())
                .and_then(|value| passwords.iter().find(|password| password.as_ref() == value))
                .map(|password| Arc::from(&**password))
        })
        .flatten();
    let valid = matched.is_some();
    // Not a login: with a masquerade set, this is a visitor to a website, and
    // is served as one on its own task, however long it stays.
    if let (false, Some(masquerade)) = (valid, masquerade) {
        tokio::spawn(crate::masquerade::serve_connection(
            h3_conn,
            (request, stream),
            masquerade,
        ));
        return Err("Hysteria2 visitor without credentials, answered as a website".into());
    }
    let response = http::Response::builder()
        .status(if valid { AUTH_STATUS } else { 404 })
        .body(())
        .map_err(|error| format!("Hysteria2 auth response: {error}"))?;
    stream
        .send_response(response)
        .await
        .map_err(|error| format!("Hysteria2 auth response: {error}"))?;
    stream
        .finish()
        .await
        .map_err(|error| format!("Hysteria2 auth finish: {error}"))?;
    if !valid {
        return Err("Hysteria2 authentication failed".into());
    }
    // Authentication is the only thing HTTP/3 is used for. From here on, every
    // bidirectional stream on this connection is a Hysteria2 proxy stream, so
    // the HTTP/3 side must stop accepting: a `Connection::accept` loop and the
    // protocol's own `accept_bi` are two consumers of the *same* quinn accept
    // queue, and whichever wins decides whether the tunnel works.
    //
    // The object is still held rather than dropped, because dropping it closes
    // the QUIC connection that the proxy streams need.
    let h3_hold = connection.clone();
    tokio::spawn(async move {
        let _h3_conn = h3_conn;
        h3_hold.closed().await;
    });
    Ok((connection, matched.expect("checked valid above")))
}

/// Read one TCP request from a freshly accepted stream and answer it.
async fn accept_tcp_stream(
    mut send: h3_quinn::quinn::SendStream,
    mut recv: h3_quinn::quinn::RecvStream,
    peer: SocketAddr,
    password: Arc<str>,
) -> Result<Accepted, String> {
    if read_varint(&mut recv).await? != TCP_REQUEST {
        return Err("invalid Hysteria2 TCP request type".into());
    }
    let address_len = read_varint(&mut recv).await?;
    if address_len > 2048 {
        return Err("Hysteria2 target authority is too long".into());
    }
    let mut address = vec![0u8; address_len as usize];
    recv.read_exact(&mut address)
        .await
        .map_err(|error| format!("Hysteria2 target: {error}"))?;
    let address = std::str::from_utf8(&address)
        .map_err(|_| "Hysteria2 target authority is not UTF-8".to_string())?;
    let destination = Destination::parse(address, zero_core::Network::Tcp)
        .ok_or_else(|| "Hysteria2 target authority is invalid".to_string())?;
    let padding_len = read_varint(&mut recv).await?;
    if padding_len > 4096 {
        return Err("Hysteria2 request padding is too large".into());
    }
    let mut padding = vec![0u8; padding_len as usize];
    recv.read_exact(&mut padding)
        .await
        .map_err(|error| format!("Hysteria2 request padding: {error}"))?;
    let response = [0u8, 0u8, 0u8];
    send.write_all(&response)
        .await
        .map_err(|error| format!("Hysteria2 TCP response: {error}"))?;
    let (app, worker) = duplex(128 * 1024);
    // The connection is shared by every stream the client opens, so the
    // bridge must not close it when this one stream ends.
    tokio::spawn(crate::relay::bridge_quic_stream(
        worker,
        send,
        recv,
        "Hysteria2 server",
    ));
    Ok(Accepted::Tcp {
        stream: boxed(app),
        destination,
        peer,
        password,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_hysteria_varints_in_the_shortest_form() {
        assert_eq!(encode_varint(0x3f).unwrap(), vec![0x3f]);
        assert_eq!(encode_varint(0x40).unwrap(), vec![0x40, 0x40]);
        assert_eq!(encode_varint(0x401).unwrap(), vec![0x44, 0x01]);
        assert_eq!(
            encode_varint(1 << 14).unwrap(),
            vec![0x80, 0x00, 0x40, 0x00]
        );
    }

    #[test]
    fn target_authority_preserves_domains_and_ipv6_brackets() {
        assert_eq!(
            target_text(&Destination::tcp(
                zero_core::Address::domain("example.com"),
                443
            )),
            "example.com:443"
        );
        assert_eq!(
            target_text(&Destination::tcp(
                zero_core::Address::from(std::net::Ipv6Addr::LOCALHOST),
                443
            )),
            "[::1]:443"
        );
    }

    #[test]
    fn udp_datagram_roundtrips_target_and_payload() {
        let destination = Destination::udp(zero_core::Address::domain("dns.example"), 53);
        let frame = encode_udp_datagram(0x1234_5678, 9, &destination, b"query").unwrap();
        let (session, packet, decoded, payload) = decode_udp_datagram(&frame).unwrap();
        assert_eq!(session, 0x1234_5678);
        assert_eq!(packet, 9);
        assert_eq!(decoded, destination);
        assert_eq!(payload, b"query");
    }

    #[test]
    fn udp_address_length_reaching_into_the_header_is_rejected_not_a_panic() {
        // 8 header bytes, length varint 15, then 11 bytes: the address end
        // (1 + 15 = 16) is within the 20-byte datagram but not within the
        // 12-byte body that follows the header.
        let mut frame = vec![0, 0, 0, 1, 0, 1, 0, 1, 15];
        frame.extend_from_slice(b"example.co:");
        assert_eq!(frame.len(), 20);
        assert!(decode_udp_datagram(&frame).is_err());
        // Every truncation of a valid datagram must fail cleanly too.
        let destination = Destination::udp(zero_core::Address::domain("dns.example"), 53);
        let valid = encode_udp_datagram(1, 1, &destination, b"").unwrap();
        for cut in 0..valid.len() {
            let _ = decode_udp_datagram(&valid[..cut]);
        }
    }

    #[test]
    fn udp_fragmented_response_is_rejected_until_reassembly_exists() {
        let destination = Destination::udp(zero_core::Address::domain("dns.example"), 53);
        let mut frame = encode_udp_datagram(1, 1, &destination, b"part").unwrap();
        frame[7] = 2;
        assert!(decode_udp_datagram(&frame).is_err());
    }

    const TEST_CA_PEM: &[u8] =
        include_bytes!("../../zero-runtime/tests/fixtures/loopback-ca.pem");
    const TEST_CERT_PEM: &[u8] =
        include_bytes!("../../zero-runtime/tests/fixtures/loopback-cert.pem");
    const TEST_KEY_PEM: &[u8] =
        include_bytes!("../../zero-runtime/tests/fixtures/loopback-key.pem");

    #[tokio::test]
    async fn hysteria2_inbound_accepts_salamander_obfuscated_tcp_and_udp() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let sal = crate::salamander::Salamander::new("hysteria-obfs-pw").unwrap();
        let mut server_tls =
            (*zero_security::server::server_config(TEST_CERT_PEM, TEST_KEY_PEM, &["h3".into()])
                .unwrap())
            .clone();
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_srv = h3_quinn::quinn::ServerConfig::with_crypto(Arc::new(
            h3_quinn::quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap(),
        ));
        let endpoint = bind_server_endpoint(
            "127.0.0.1:0".parse().unwrap(),
            quic_srv,
            Some(&sal),
        )
        .unwrap();
        let addr = endpoint.local_addr().unwrap();
        let mut acceptor = Acceptor::new(endpoint);
        let passwords: Arc<[Box<str>]> = Arc::from(vec!["hy2-pass".into()]);

        let srv = tokio::spawn(async move {
            let mut tcp_done = false;
            let mut udp_done = false;
            while !(tcp_done && udp_done) {
                match acceptor.accept(&passwords).await {
                    Ok(Some(Accepted::Tcp { mut stream, .. })) => {
                        let mut buf = [0u8; 10];
                        stream.read_exact(&mut buf).await.unwrap();
                        assert_eq!(&buf, b"sal-tcp-ok");
                        stream.write_all(b"sal-tcp-re").await.unwrap();
                        stream.flush().await.unwrap();
                        tcp_done = true;
                    }
                    Ok(Some(Accepted::Udp {
                        connection,
                        session_id,
                        packet_id,
                        destination,
                        payload,
                        ..
                    })) => {
                        assert_eq!(&payload, b"sal-udp");
                        let reply =
                            encode_udp_datagram(session_id, packet_id, &destination, b"udp-ack")
                                .unwrap();
                        connection.send_datagram(Bytes::from(reply)).unwrap();
                        udp_done = true;
                    }
                    Ok(None) => break,
                    Err(_) => continue,
                }
            }
        });

        let tls = zero_security::TlsParams::new("zray.test")
            .with_extra_roots(vec![TEST_CA_PEM.to_vec()]);
        let client_shape = QuicShape {
            salamander: Some(sal),
            ..QuicShape::default()
        };
        let tcp_dst = Destination::tcp(zero_core::Address::domain("example.com"), 443);
        let mut stream = connect(&[addr], &tls, "hy2-pass", &client_shape, &tcp_dst)
            .await
            .expect("matching salamander password connects");
        stream.write_all(b"sal-tcp-ok").await.unwrap();
        let mut reply = [0u8; 10];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"sal-tcp-re");

        let udp_dst = Destination::udp(zero_core::Address::domain("dns.example"), 53);
        let (_src, udp_reply) =
            exchange_udp(&[addr], &tls, "hy2-pass", &client_shape, &udp_dst, b"sal-udp")
                .await
                .unwrap();
        assert_eq!(&udp_reply, b"udp-ack");

        // Wrong Salamander password must fail to connect.
        let wrong_shape = QuicShape {
            salamander: Some(crate::salamander::Salamander::new("wrong-obfs-pw").unwrap()),
            ..QuicShape::default()
        };
        assert!(
            timeout(
                Duration::from_secs(6),
                connect(&[addr], &tls, "hy2-pass", &wrong_shape, &tcp_dst),
            )
            .await
            .is_ok_and(|res| res.is_err()),
            "wrong salamander password must not connect"
        );

        let _ = timeout(Duration::from_secs(3), srv).await;
        crate::quic_pool::close_all_to(addr);
    }
}

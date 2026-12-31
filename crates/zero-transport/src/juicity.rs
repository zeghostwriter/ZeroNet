//! Juicity QUIC carrier (client side).
//!
//! Juicity rides one authenticated QUIC connection per server, like TUIC, but
//! carries each proxied request on its own bidirectional stream rather than in
//! datagrams: a TCP request is a stream whose first bytes name the target, and
//! a UDP request is a stream that frames every datagram with its address. The
//! wire contract follows the MIT-licensed `daeuniverse/outbound` reference and
//! the `juicity` server:
//!
//! * **Authentication** is one unidirectional stream carrying a TUIC-style
//!   `Authenticate` command — `[VER=0][CMD=0][uuid(16)][token(32)]`, where the
//!   token is TLS exported keying material over the uuid and password. The
//!   server reads those 50 bytes once per connection; finishing the stream
//!   after them is fine (the server treats it as a client with no full-cone
//!   underlay).
//! * A **TCP** stream opens with `[network=1][addr]` and then relays bytes,
//!   where `addr` is the trojan metadata `[type][host][port]`.
//! * A **UDP** stream opens with `[network=3][addr]` and then frames each
//!   datagram as `[addr][len(16-bit BE)][payload]`; responses use the same
//!   datagram framing, with no stream header.
//!
//! The runtime owns routing; this module only turns a QUIC connection into a
//! byte stream (`connect`) or one request/response datagram exchange
//! (`exchange_udp`).

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::duplex;
use tokio::time::{timeout, Duration};
use zero_core::{boxed, BoxStream, Destination};

/// Juicity's command version. Both the version byte and the command byte of
/// the authentication command are zero (`Version0`, `AuthenticateType`).
const VERSION: u8 = 0;
const AUTHENTICATE: u8 = 0;
/// Trojan "network" selector that opens the stream: TCP relays bytes, UDP
/// frames datagrams.
const NETWORK_TCP: u8 = 1;
const NETWORK_UDP: u8 = 3;
/// Longest trojan hostname the one-byte length field can describe.
const MAX_DOMAIN: usize = 255;
/// Bound on one UDP request/response exchange.
const UDP_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(5);
/// Client keep-alive and idle timeout, matching the reference dialer (5 s
/// keep-alive) and the QUIC carriers in this crate (60 s idle).
const CLIENT_KEEP_ALIVE: Duration = Duration::from_secs(5);
const CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// TLS verification policy specific to Juicity outbounds.
///
/// Verification is mandatory by default (`allow_insecure: false`). When
/// `pinned_certchain_sha256` is non-empty, pins are parsed via
/// [`zero_security::pin::parse_sha256_pins`] and enforced with
/// [`zero_security::pin::PinMode::AnyInChain`] — taking precedence over
/// `allow_insecure` and failing closed on malformed or mismatched pins.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JuicityTlsPolicy {
    /// Hex or base64 SHA-256 digests accepted for the server leaf or any
    /// intermediate certificate in its presented chain.
    pub pinned_certchain_sha256: Vec<String>,
    /// Explicit opt-in to disable certificate verification when no pins are set.
    pub allow_insecure: bool,
}

impl JuicityTlsPolicy {
    /// Build a policy pinning one or more certificate/chain SHA-256 digests.
    pub fn pinned<I, S>(pins: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            pinned_certchain_sha256: pins.into_iter().map(Into::into).collect(),
            allow_insecure: false,
        }
    }

    /// Build a policy explicitly opting into insecure TLS verification.
    pub fn insecure(allow_insecure: bool) -> Self {
        Self {
            pinned_certchain_sha256: Vec::new(),
            allow_insecure,
        }
    }

    /// Append a stable discriminator so pooled QUIC connections never share
    /// across distinct pinning or `allow_insecure` choices.
    fn pool_discriminator(&self) -> String {
        let mut out = format!("insecure={};pins=", self.allow_insecure);
        for pin in &self.pinned_certchain_sha256 {
            out.push_str(pin.trim());
            out.push(',');
        }
        out
    }
}

/// Apply [`JuicityTlsPolicy`] onto `tls` and force ALPN to `h3`.
pub fn apply_tls_policy(
    tls: &zero_security::TlsParams,
    policy: &JuicityTlsPolicy,
) -> Result<zero_security::TlsParams, String> {
    let mut tls = tls.clone();
    tls.alpn = vec![b"h3".to_vec()];
    let pin_policy = zero_security::pin::PinPolicy::from_options(
        &policy.pinned_certchain_sha256,
        zero_security::pin::PinMode::AnyInChain,
        policy.allow_insecure,
    )
    .map_err(|error| format!("Juicity TLS pin policy: {error}"))?;
    pin_policy
        .apply_to_tls(&mut tls)
        .map_err(|error| format!("Juicity TLS pin verifier: {error}"))?;
    Ok(tls)
}

/// Build a QUIC client endpoint and the TLS parameters to dial with. ALPN is
/// forced to `h3`, which is the only protocol a Juicity server offers.
fn tls_client_config(
    addrs: &[SocketAddr],
    tls: &zero_security::TlsParams,
    policy: &JuicityTlsPolicy,
) -> Result<(h3_quinn::quinn::Endpoint, zero_security::TlsParams), String> {
    if addrs.is_empty() {
        return Err("Juicity has no resolved endpoint".into());
    }
    let tls = apply_tls_policy(tls, policy)?;
    let rustls = zero_security::try_client_config(&tls)
        .map_err(|error| format!("Juicity TLS configuration: {error}"))?;
    let crypto = h3_quinn::quinn::crypto::rustls::QuicClientConfig::try_from((*rustls).clone())
        .map_err(|error| format!("Juicity TLS configuration: {error}"))?;
    let mut client_config = h3_quinn::quinn::ClientConfig::new(Arc::new(crypto));
    client_config.transport_config(Arc::new(crate::relay::quic_transport(
        CLIENT_IDLE_TIMEOUT,
        Some(CLIENT_KEEP_ALIVE),
    )));
    let bind: SocketAddr = if addrs[0].is_ipv6() {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
    };
    let mut endpoint = crate::relay::protected_client_endpoint(bind)
        .map_err(|error| format!("Juicity endpoint: {error}"))?;
    endpoint.set_default_client_config(client_config);
    Ok((endpoint, tls))
}

async fn connect_quic(
    addrs: &[SocketAddr],
    tls: &zero_security::TlsParams,
    policy: &JuicityTlsPolicy,
) -> Result<(h3_quinn::quinn::Endpoint, h3_quinn::quinn::Connection), String> {
    let (endpoint, tls) = tls_client_config(addrs, tls, policy)?;
    let connection = crate::relay::connect_quic_endpoint(
        &endpoint,
        addrs,
        &tls.server_name,
        "Juicity QUIC",
    )
    .await?;
    Ok((endpoint, connection))
}

/// Send the one-shot authentication command on a fresh unidirectional stream.
///
/// The token is the same TLS exported keying material TUIC uses, so a Juicity
/// server (which recomputes it the same way) accepts a correct uuid/password
/// pair and nothing else. The stream is finished after the 50-byte command;
/// the full-cone underlay this client does not use would otherwise keep it
/// open.
async fn authenticate(
    connection: &h3_quinn::quinn::Connection,
    uuid: &[u8; 16],
    password: &str,
) -> Result<(), String> {
    let mut token = [0u8; 32];
    connection
        .export_keying_material(&mut token, uuid, password.as_bytes())
        .map_err(|error| format!("Juicity key export: {error:?}"))?;
    let mut stream = connection
        .open_uni()
        .await
        .map_err(|error| format!("Juicity auth stream: {error}"))?;
    let mut command = Vec::with_capacity(50);
    command.push(VERSION);
    command.push(AUTHENTICATE);
    command.extend_from_slice(uuid);
    command.extend_from_slice(&token);
    stream
        .write_all(&command)
        .await
        .map_err(|error| format!("Juicity auth write: {error}"))?;
    stream
        .finish()
        .map_err(|error| format!("Juicity auth finish: {error}"))?;
    Ok(())
}

/// Encode the trojan metadata `[type][host][port]` for a destination.
///
/// Address types follow trojan: IPv4 = 1 (4 bytes), domain = 3 (one length
/// byte then the name), IPv6 = 4 (16 bytes); the port is two big-endian bytes.
fn encode_address(destination: &Destination) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(1 + MAX_DOMAIN + 3);
    match &destination.address {
        zero_core::Address::Ip(std::net::IpAddr::V4(ip)) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        zero_core::Address::Ip(std::net::IpAddr::V6(ip)) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
        zero_core::Address::Domain(domain) => {
            let bytes = domain.as_bytes();
            if bytes.is_empty() || bytes.len() > MAX_DOMAIN {
                return Err("Juicity hostname is outside the one-byte length limit".into());
            }
            out.push(3);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
    }
    out.extend_from_slice(&destination.port.to_be_bytes());
    Ok(out)
}

/// Read one trojan metadata address from a stream, returning it as a UDP
/// destination (the only caller is the UDP response reader).
async fn read_address(stream: &mut h3_quinn::quinn::RecvStream) -> Result<Destination, String> {
    let mut kind = [0u8; 1];
    stream
        .read_exact(&mut kind)
        .await
        .map_err(|error| format!("Juicity address type: {error}"))?;
    let address = match kind[0] {
        1 => {
            let mut bytes = [0u8; 4];
            stream
                .read_exact(&mut bytes)
                .await
                .map_err(|error| format!("Juicity IPv4 address: {error}"))?;
            zero_core::Address::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::from(bytes)))
        }
        3 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .await
                .map_err(|error| format!("Juicity hostname length: {error}"))?;
            let mut bytes = vec![0u8; len[0] as usize];
            stream
                .read_exact(&mut bytes)
                .await
                .map_err(|error| format!("Juicity hostname: {error}"))?;
            let host = std::str::from_utf8(&bytes)
                .map_err(|_| "Juicity hostname is not UTF-8".to_string())?;
            zero_core::Address::parse_host(host)
        }
        4 => {
            let mut bytes = [0u8; 16];
            stream
                .read_exact(&mut bytes)
                .await
                .map_err(|error| format!("Juicity IPv6 address: {error}"))?;
            zero_core::Address::Ip(std::net::IpAddr::V6(std::net::Ipv6Addr::from(bytes)))
        }
        other => return Err(format!("Juicity address type {other} is invalid")),
    };
    let mut port = [0u8; 2];
    stream
        .read_exact(&mut port)
        .await
        .map_err(|error| format!("Juicity port: {error}"))?;
    Ok(Destination::udp(address, u16::from_be_bytes(port)))
}

/// The pooled, authenticated connection to a Juicity server (see
/// [`crate::quic_pool`]). Authentication is a one-way command, sent once per
/// connection; every stream after it rides the same connection.
async fn pooled(
    addrs: &[SocketAddr],
    tls: &zero_security::TlsParams,
    policy: &JuicityTlsPolicy,
    uuid: &[u8; 16],
    password: &str,
) -> Result<(String, std::sync::Arc<crate::quic_pool::Pooled>), String> {
    let mut secret = uuid.to_vec();
    secret.extend_from_slice(password.as_bytes());
    secret.push(0);
    secret.extend_from_slice(policy.pool_discriminator().as_bytes());
    let key = crate::quic_pool::key("juicity", addrs, tls, &secret);
    let pooled = crate::quic_pool::get(&key, || async {
        let (endpoint, connection) = connect_quic(addrs, tls, policy).await?;
        authenticate(&connection, uuid, password).await?;
        Ok((endpoint, connection))
    })
    .await?;
    Ok((key, pooled))
}

/// Open a bidirectional stream on the pooled connection, dialling a fresh
/// connection once if the pooled one has died since it was last used.
async fn open_bi(
    addrs: &[SocketAddr],
    tls: &zero_security::TlsParams,
    policy: &JuicityTlsPolicy,
    uuid: &[u8; 16],
    password: &str,
) -> Result<
    (
        crate::quic_pool::StreamGuard,
        h3_quinn::quinn::SendStream,
        h3_quinn::quinn::RecvStream,
    ),
    String,
> {
    let mut opened = None;
    for attempt in 0..2 {
        let (key, pooled) = pooled(addrs, tls, policy, uuid, password).await?;
        match pooled.connection.open_bi().await {
            Ok(pair) => {
                opened = Some((pooled.stream_guard(), pair));
                break;
            }
            Err(error) if attempt == 0 => {
                tracing::debug!(%error, "Juicity pooled connection is gone; dialling anew");
                crate::quic_pool::evict(&key, &pooled);
            }
            Err(error) => return Err(format!("Juicity stream: {error}")),
        }
    }
    let (guard, (send, recv)) = opened.ok_or("Juicity stream: no connection")?;
    Ok((guard, send, recv))
}

/// Open an authenticated Juicity TCP stream to `destination` with default
/// mandatory certificate verification.
pub async fn connect(
    addrs: &[SocketAddr],
    tls: &zero_security::TlsParams,
    uuid: &[u8; 16],
    password: &str,
    destination: &Destination,
) -> Result<BoxStream, String> {
    let policy = JuicityTlsPolicy {
        pinned_certchain_sha256: Vec::new(),
        allow_insecure: tls.insecure,
    };
    connect_with_policy(addrs, tls, &policy, uuid, password, destination).await
}

/// Open an authenticated Juicity TCP stream using explicit pinning and
/// `allow_insecure` policy.
pub async fn connect_with_policy(
    addrs: &[SocketAddr],
    tls: &zero_security::TlsParams,
    policy: &JuicityTlsPolicy,
    uuid: &[u8; 16],
    password: &str,
    destination: &Destination,
) -> Result<BoxStream, String> {
    if destination.network != zero_core::Network::Tcp {
        return Err("Juicity stream connect requires a TCP destination".into());
    }
    let (guard, mut send, recv) = open_bi(addrs, tls, policy, uuid, password).await?;
    // `[network=1][addr]`. The header goes out on its own, which both avoids
    // the deadlock where the target speaks first and matches the reference's
    // 100 ms "flush the header even with no payload" timer.
    let mut header = vec![NETWORK_TCP];
    header.extend_from_slice(&encode_address(destination)?);
    tokio::time::timeout(
        crate::relay::QUIC_HANDSHAKE_TIMEOUT,
        send.write_all(&header),
    )
    .await
    .map_err(|_| "Juicity TCP header timed out".to_string())?
    .map_err(|error| format!("Juicity TCP header: {error}"))?;
    let (app, worker) = duplex(128 * 1024);
    tokio::spawn(async move {
        crate::relay::bridge_quic_stream(worker, send, recv, "Juicity").await;
        // The connection stays in the pool for the next stream.
        drop(guard);
    });
    Ok(boxed(app))
}

/// Exchange one Juicity UDP datagram and wait for the matching response.
///
/// A UDP stream opens with `[network=3][addr]`; each datagram on it is framed
/// `[addr][len(16-bit BE)][payload]`. For a single request/response the client
/// writes the stream header and one framed datagram, then reads one framed
/// response datagram (responses carry no stream header). The destination
/// returned is the address the server reports the response came from.
pub async fn exchange_udp(
    addrs: &[SocketAddr],
    tls: &zero_security::TlsParams,
    uuid: &[u8; 16],
    password: &str,
    destination: &Destination,
    payload: &[u8],
) -> Result<(Destination, Vec<u8>), String> {
    let policy = JuicityTlsPolicy {
        pinned_certchain_sha256: Vec::new(),
        allow_insecure: tls.insecure,
    };
    exchange_udp_with_policy(addrs, tls, &policy, uuid, password, destination, payload).await
}

/// Exchange one Juicity UDP datagram using explicit pinning and
/// `allow_insecure` policy.
pub async fn exchange_udp_with_policy(
    addrs: &[SocketAddr],
    tls: &zero_security::TlsParams,
    policy: &JuicityTlsPolicy,
    uuid: &[u8; 16],
    password: &str,
    destination: &Destination,
    payload: &[u8],
) -> Result<(Destination, Vec<u8>), String> {
    if destination.network != zero_core::Network::Udp {
        return Err("Juicity packet exchange requires a UDP destination".into());
    }
    if payload.len() > u16::MAX as usize {
        return Err("Juicity UDP payload is too large".into());
    }
    let address = encode_address(destination)?;
    // Stream header `[network=3][addr]`, then the datagram frame
    // `[addr][len][payload]`.
    let mut request = Vec::with_capacity(1 + address.len() * 2 + 2 + payload.len());
    request.push(NETWORK_UDP);
    request.extend_from_slice(&address);
    request.extend_from_slice(&address);
    request.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    request.extend_from_slice(payload);

    let (guard, mut send, mut recv) = open_bi(addrs, tls, policy, uuid, password).await?;
    let exchange = async {
        send.write_all(&request)
            .await
            .map_err(|error| format!("Juicity UDP request: {error}"))?;
        let source = read_address(&mut recv).await?;
        let mut length = [0u8; 2];
        recv.read_exact(&mut length)
            .await
            .map_err(|error| format!("Juicity UDP length: {error}"))?;
        let length = u16::from_be_bytes(length) as usize;
        let mut response = vec![0u8; length];
        recv.read_exact(&mut response)
            .await
            .map_err(|error| format!("Juicity UDP payload: {error}"))?;
        Ok::<_, String>((source, response))
    };
    let result = timeout(UDP_EXCHANGE_TIMEOUT, exchange)
        .await
        .map_err(|_| "Juicity UDP response timed out".to_string())?;
    drop(guard);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_framing_matches_trojan_layout() {
        let v4 = encode_address(&Destination::tcp(
            zero_core::Address::Ip("192.0.2.1".parse().unwrap()),
            443,
        ))
        .unwrap();
        assert_eq!(v4, vec![1, 192, 0, 2, 1, 0x01, 0xbb]);

        let domain =
            encode_address(&Destination::tcp(zero_core::Address::domain("ex.com"), 80)).unwrap();
        assert_eq!(
            domain,
            vec![3, 6, b'e', b'x', b'.', b'c', b'o', b'm', 0x00, 0x50]
        );

        let v6 = encode_address(&Destination::udp(
            zero_core::Address::Ip("2001:db8::1".parse().unwrap()),
            53,
        ))
        .unwrap();
        assert_eq!(v6[0], 4);
        assert_eq!(v6.len(), 1 + 16 + 2);
        assert_eq!(&v6[17..], &[0x00, 0x35]);
    }

    #[test]
    fn hostname_over_the_length_limit_is_rejected() {
        let long = "a".repeat(256);
        let destination = Destination::tcp(zero_core::Address::domain(long), 443);
        assert!(encode_address(&destination).is_err());
    }

    const TEST_CERT_PEM: &[u8] =
        include_bytes!("../../zero-runtime/tests/fixtures/loopback-cert.pem");
    const TEST_KEY_PEM: &[u8] =
        include_bytes!("../../zero-runtime/tests/fixtures/loopback-key.pem");

    fn test_leaf_der() -> rustls::pki_types::CertificateDer<'static> {
        use rustls::pki_types::pem::PemObject;
        rustls::pki_types::CertificateDer::from_pem_slice(TEST_CERT_PEM).unwrap()
    }

    async fn spawn_juicity_loopback(
        expected_uuid: [u8; 16],
        expected_password: String,
    ) -> SocketAddr {
        let mut server_tls =
            (*zero_security::server::server_config(TEST_CERT_PEM, TEST_KEY_PEM, &["h3".into()])
                .unwrap())
            .clone();
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_srv = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap(),
        ));
        let endpoint = quinn::Endpoint::server(quic_srv, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = endpoint.local_addr().unwrap();
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let pw = expected_password.clone();
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else {
                        return;
                    };
                    let Ok(mut auth_stream) = conn.accept_uni().await else {
                        return;
                    };
                    let mut auth = [0u8; 50];
                    if auth_stream.read_exact(&mut auth).await.is_err() {
                        return;
                    }
                    let mut token = [0u8; 32];
                    conn.export_keying_material(&mut token, &expected_uuid, pw.as_bytes())
                        .unwrap();
                    if auth[0] != VERSION
                        || auth[1] != AUTHENTICATE
                        || &auth[2..18] != expected_uuid.as_slice()
                        || &auth[18..50] != token.as_slice()
                    {
                        return;
                    }
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let mut net = [0u8; 1];
                        if recv.read_exact(&mut net).await.is_err() || net[0] != NETWORK_TCP {
                            continue;
                        }
                        if read_address(&mut recv).await.is_err() {
                            continue;
                        }
                        let mut buf = [0u8; 64];
                        if let Ok(Some(n)) = recv.read(&mut buf).await {
                            let _ = send.write_all(&buf[..n]).await;
                            let _ = send.finish();
                        }
                    }
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn juicity_pin_policy_enforces_pin_and_default_verification() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let uuid = [0x11u8; 16];
        let password = "juicity-secret".to_string();
        let addr = spawn_juicity_loopback(uuid, password.clone()).await;
        let dst = Destination::tcp(zero_core::Address::domain("example.com"), 443);
        let base_tls = zero_security::TlsParams::new("zray.test");
        let leaf_pin = zero_security::pin::cert_sha256(&test_leaf_der());
        let hex_pin = leaf_pin
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();

        // 1. Default policy rejects untrusted self-signed cert.
        assert!(connect_with_policy(
            &[addr],
            &base_tls,
            &JuicityTlsPolicy::default(),
            &uuid,
            &password,
            &dst,
        )
        .await
        .is_err());

        // 2. Malformed pin fails closed.
        assert!(connect_with_policy(
            &[addr],
            &base_tls,
            &JuicityTlsPolicy::pinned(["not-a-valid-pin"]),
            &uuid,
            &password,
            &dst,
        )
        .await
        .is_err());

        // 3. Mismatched pin fails even if allow_insecure is true.
        let mismatch = JuicityTlsPolicy {
            pinned_certchain_sha256: vec!["00".repeat(32)],
            allow_insecure: true,
        };
        assert!(connect_with_policy(&[addr], &base_tls, &mismatch, &uuid, &password, &dst)
            .await
            .is_err());

        // 4. Matching pin succeeds and transfers bytes end-to-end.
        let mut s = connect_with_policy(
            &[addr],
            &base_tls,
            &JuicityTlsPolicy::pinned([hex_pin]),
            &uuid,
            &password,
            &dst,
        )
        .await
        .expect("matching pin should connect");
        s.write_all(b"pinned-ok").await.unwrap();
        let mut back = [0u8; 9];
        s.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"pinned-ok");

        // 5. Explicit allow_insecure succeeds when no pins are set.
        let mut s2 = connect_with_policy(
            &[addr],
            &base_tls,
            &JuicityTlsPolicy::insecure(true),
            &uuid,
            &password,
            &dst,
        )
        .await
        .expect("explicit allow_insecure should connect");
        s2.write_all(b"insecure!").await.unwrap();
        let mut back2 = [0u8; 9];
        s2.read_exact(&mut back2).await.unwrap();
        assert_eq!(&back2, b"insecure!");

        crate::quic_pool::close_all_to(addr);
    }
}

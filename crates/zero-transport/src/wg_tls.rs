//! WireGuard-over-TLS and length-prefixed WireGuard-over-TCP framing carrier.
//!
//! Frames each WireGuard UDP packet with a 2-byte big-endian length prefix
//! (`[len_hi, len_lo][wg_packet...]`), optionally wrapped in TLS via
//! `zero-security` with custom SNI and an optional socket-protector hook
//! invoked before the TCP `connect()`. Used by Fluxcore `WG-TLS` and
//! Mozilla-style WG-over-TCP carriers.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zero_core::BoxStream;

/// Maximum WireGuard frame payload size permitted by the 2-byte length header.
pub const MAX_WG_FRAME_LEN: usize = u16::MAX as usize;
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Optional per-socket descriptor protector invoked before TCP connect.
pub type SocketProtectFn = Arc<dyn Fn(i32) -> io::Result<()> + Send + Sync>;

/// Configuration for dialing a WireGuard-over-TCP or WireGuard-over-TLS server.
#[derive(Clone)]
pub struct WgTlsConfig {
    pub server_host: String,
    pub server_port: u16,
    /// When `true`, wrap the TCP connection in TLS before 2-byte framing.
    pub use_tls: bool,
    /// Optional SNI override used when `use_tls` is `true`.
    pub sni: Option<String>,
    /// TLS parameters (verification enabled by default).
    pub tls: zero_security::TlsParams,
    /// Optional custom socket protector callback executed before `connect()`.
    pub protect_fd: Option<SocketProtectFn>,
    pub connect_timeout: Duration,
}

impl fmt::Debug for WgTlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WgTlsConfig")
            .field("server_host", &self.server_host)
            .field("server_port", &self.server_port)
            .field("use_tls", &self.use_tls)
            .field("sni", &self.sni)
            .field("has_protect_fd", &self.protect_fd.is_some())
            .field("connect_timeout", &self.connect_timeout)
            .finish()
    }
}

impl WgTlsConfig {
    pub fn new_tls(server_host: impl Into<String>, server_port: u16) -> Self {
        let host = server_host.into();
        let tls = zero_security::TlsParams::new(host.clone());
        Self {
            server_host: host,
            server_port,
            use_tls: true,
            sni: None,
            tls,
            protect_fd: None,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        }
    }

    pub fn new_tcp(server_host: impl Into<String>, server_port: u16) -> Self {
        let host = server_host.into();
        let tls = zero_security::TlsParams::new(host.clone());
        Self {
            server_host: host,
            server_port,
            use_tls: false,
            sni: None,
            tls,
            protect_fd: None,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        }
    }

    pub fn with_sni(mut self, sni: impl Into<String>) -> Self {
        self.sni = Some(sni.into());
        self
    }

    pub fn with_protector(mut self, protector: SocketProtectFn) -> Self {
        self.protect_fd = Some(protector);
        self
    }

    pub fn effective_sni(&self) -> &str {
        self.sni
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.server_host)
    }
}

/// 2-byte big-endian length-prefixed WireGuard packet stream over TCP or TLS.
pub struct WgFramedStream<S> {
    inner: S,
}

impl<S> WgFramedStream<S> {
    pub fn new(inner: S) -> Self {
        Self { inner }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> WgFramedStream<S> {
    /// Write one length-prefixed WireGuard packet and flush immediately.
    pub async fn write_packet(&mut self, packet: &[u8]) -> io::Result<()> {
        if packet.is_empty() || packet.len() > MAX_WG_FRAME_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "WireGuard frame length {} out of range 1..={MAX_WG_FRAME_LEN}",
                    packet.len()
                ),
            ));
        }
        let header = (packet.len() as u16).to_be_bytes();
        self.inner.write_all(&header).await?;
        self.inner.write_all(packet).await?;
        self.inner.flush().await
    }

    /// Read one length-prefixed WireGuard packet.
    ///
    /// Returns `Ok(None)` on clean EOF at a packet boundary.
    pub async fn read_packet(&mut self) -> io::Result<Option<Vec<u8>>> {
        let mut header = [0u8; 2];
        match self.inner.read_exact(&mut header).await {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }
        let len = u16::from_be_bytes(header) as usize;
        if len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WireGuard frame length is zero",
            ));
        }
        let mut packet = vec![0u8; len];
        self.inner.read_exact(&mut packet).await?;
        Ok(Some(packet))
    }

    /// Gracefully shut down the underlying stream.
    pub async fn shutdown(&mut self) -> io::Result<()> {
        self.inner.shutdown().await
    }
}

/// Dial TCP (running both the global socket protector and `config.protect_fd`
/// before `connect()`), optionally wrap in TLS with `config.sni`, and return a
/// [`WgFramedStream`].
pub async fn connect(config: &WgTlsConfig) -> Result<WgFramedStream<BoxStream>, String> {
    if config.server_host.trim().is_empty() || config.server_port == 0 {
        return Err("WG-TLS server endpoint is empty or has port 0".into());
    }

    let attempt = async {
        let tcp = connect_tcp_with_hook(
            &config.server_host,
            config.server_port,
            config.protect_fd.as_deref(),
        )
        .await?;
        let raw = zero_core::boxed(tcp);
        if config.use_tls {
            wrap_tls_client(raw, config).await
        } else {
            Ok(WgFramedStream::new(raw))
        }
    };

    tokio::time::timeout(config.connect_timeout, attempt)
        .await
        .map_err(|_| format!("WG-TLS connect timed out after {:?}", config.connect_timeout))?
}

/// Wrap an already-connected stream in TLS according to `config` and return a
/// [`WgFramedStream`].
pub async fn wrap_tls_client(
    stream: BoxStream,
    config: &WgTlsConfig,
) -> Result<WgFramedStream<BoxStream>, String> {
    let mut tls_params = config.tls.clone();
    tls_params.server_name = config.effective_sni().to_string();
    let tls = zero_security::connect(stream, &tls_params)
        .await
        .map_err(|e| format!("WG-TLS handshake: {e}"))?;
    Ok(WgFramedStream::new(zero_core::boxed(tls)))
}

/// Accept a server-side WG-over-TLS stream and return a [`WgFramedStream`].
pub async fn accept_tls(
    stream: BoxStream,
    server_config: Arc<rustls::ServerConfig>,
) -> Result<WgFramedStream<BoxStream>, String> {
    let tls = zero_security::server::accept(stream, server_config)
        .await
        .map_err(|e| format!("WG-TLS server accept: {e}"))?;
    Ok(WgFramedStream::new(zero_core::boxed(tls)))
}

async fn connect_tcp_with_hook(
    host: &str,
    port: u16,
    protect_fd: Option<&(dyn Fn(i32) -> io::Result<()> + Send + Sync)>,
) -> Result<tokio::net::TcpStream, String> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("WG-TLS DNS resolve {host}:{port}: {e}"))?
        .collect();
    let mut last_err = None;
    for addr in addrs {
        let res = async {
            let socket = if addr.is_ipv4() {
                tokio::net::TcpSocket::new_v4()?
            } else {
                tokio::net::TcpSocket::new_v6()?
            };
            zero_core::platform::protect_socket(&socket)?;
            #[cfg(unix)]
            if let Some(hook) = protect_fd {
                use std::os::fd::AsRawFd;
                hook(socket.as_raw_fd())?;
            }
            #[cfg(not(unix))]
            let _ = protect_fd;
            let tcp = socket.connect(addr).await?;
            let _ = tcp.set_nodelay(true);
            Ok::<_, io::Error>(tcp)
        }
        .await;
        match res {
            Ok(tcp) => return Ok(tcp),
            Err(e) => last_err = Some(e),
        }
    }
    Err(format!(
        "WG-TLS TCP connect {host}:{port} failed: {}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "no resolved addresses".into())
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    const TEST_CA: &[u8] = include_bytes!("../../zero-runtime/tests/fixtures/loopback-ca.pem");
    const TEST_CERT: &[u8] = include_bytes!("../../zero-runtime/tests/fixtures/loopback-cert.pem");
    const TEST_KEY: &[u8] = include_bytes!("../../zero-runtime/tests/fixtures/loopback-key.pem");

    #[tokio::test]
    async fn wg_over_tcp_frames_packets_and_rejects_invalid_sizes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let init_pkt = vec![0x01u8; 148]; // WireGuard handshake initiation size
        let data_pkt: Vec<u8> = (0..1280).map(|i| (i % 251) as u8).collect();
        let expected_init = init_pkt.clone();
        let expected_data = data_pkt.clone();

        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut framed = WgFramedStream::new(tcp);
            let p1 = framed.read_packet().await.unwrap().unwrap();
            assert_eq!(p1, expected_init);
            let p2 = framed.read_packet().await.unwrap().unwrap();
            assert_eq!(p2, expected_data);
            framed.write_packet(&p2).await.unwrap();
            assert_eq!(framed.read_packet().await.unwrap(), None);
        });

        let cfg = WgTlsConfig::new_tcp("127.0.0.1", addr.port());
        let mut client = connect(&cfg).await.unwrap();
        assert!(client.write_packet(&[]).await.is_err());
        assert!(client.write_packet(&vec![0u8; MAX_WG_FRAME_LEN + 1]).await.is_err());
        client.write_packet(&init_pkt).await.unwrap();
        client.write_packet(&data_pkt).await.unwrap();
        let echoed = client.read_packet().await.unwrap().unwrap();
        assert_eq!(echoed, data_pkt);
        client.shutdown().await.unwrap();
        srv.await.unwrap();

        // Zero-length frame is rejected cleanly.
        let (a, mut b) = tokio::io::duplex(64);
        b.write_all(&[0, 0]).await.unwrap();
        let mut reader = WgFramedStream::new(a);
        assert!(reader.read_packet().await.is_err());
    }

    #[tokio::test]
    async fn wg_over_tls_loopback_uses_custom_sni_and_protector_hook() {
        let server_cfg = zero_security::server::server_config(TEST_CERT, TEST_KEY, &[]).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (sni_tx, sni_rx) = tokio::sync::oneshot::channel();

        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = zero_security::server::accept(tcp, server_cfg).await.unwrap();
            let _ = sni_tx.send(tls.get_ref().1.server_name().map(str::to_string));
            let mut framed = WgFramedStream::new(tls);
            let pkt = framed.read_packet().await.unwrap().unwrap();
            assert_eq!(pkt.len(), 148);
            let mut reply = vec![0x02u8; 92]; // WireGuard handshake response size
            reply[4..8].copy_from_slice(&pkt[4..8]);
            framed.write_packet(&reply).await.unwrap();
        });

        let protected = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&protected);
        let mut cfg = WgTlsConfig::new_tls("127.0.0.1", addr.port())
            .with_sni("zray.test")
            .with_protector(Arc::new(move |fd| {
                assert!(fd >= 0);
                flag.store(true, Ordering::SeqCst);
                Ok(())
            }));
        cfg.tls = zero_security::TlsParams::new("unused").with_extra_roots(vec![TEST_CA.to_vec()]);

        let mut client = connect(&cfg).await.unwrap();
        #[cfg(unix)]
        assert!(protected.load(Ordering::SeqCst));
        assert_eq!(sni_rx.await.unwrap().as_deref(), Some("zray.test"));

        let mut req = vec![0x01u8; 148];
        req[4..8].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        client.write_packet(&req).await.unwrap();
        let resp = client.read_packet().await.unwrap().unwrap();
        assert_eq!(resp.len(), 92);
        assert_eq!(&resp[4..8], &[0xde, 0xad, 0xbe, 0xef]);
        srv.await.unwrap();
    }
}

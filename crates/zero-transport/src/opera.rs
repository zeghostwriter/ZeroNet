//! Clean-room async Opera HTTPS `CONNECT` proxy transport over TLS.
//!
//! Supports `fake_sni`, server host/port override (dialing a bootstrap or
//! clean IP while keeping the desired TLS SNI), `Proxy-Authorization` headers,
//! and an optional [`TcpConnector`] callback for custom DNS bootstrap, socket
//! protection, or ClientHello shaping.

use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use zero_core::BoxStream;

const MAX_HEADER_BYTES: usize = 32 * 1024;
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36 OPR/119.0.0.0";

/// Boxed `Send` future returned by a custom [`TcpConnector`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Optional callback used to establish the underlying TCP/byte stream to
/// `(host, port)` (e.g., custom bootstrap DNS, socket protection, or framing).
pub type TcpConnector =
    Arc<dyn Fn(String, u16) -> BoxFuture<'static, io::Result<BoxStream>> + Send + Sync>;

/// Configuration for an Opera HTTPS `CONNECT` proxy tunnel.
#[derive(Clone)]
pub struct OperaProxyConfig {
    /// Logical proxy server hostname (also used as default SNI and dial host).
    pub server_host: String,
    /// Logical proxy server port.
    pub server_port: u16,
    /// Optional SNI override sent in the TLS ClientHello.
    pub fake_sni: Option<String>,
    /// Optional IP or hostname override for the TCP connection target.
    pub override_host: Option<String>,
    /// Optional port override for the TCP connection target.
    pub override_port: Option<u16>,
    /// Optional `Proxy-Authorization` header value (e.g., `"Basic <base64>"`).
    pub proxy_auth: Option<String>,
    /// Optional HTTP `User-Agent` header.
    pub user_agent: Option<String>,
    /// TLS parameters (certificate verification stays enabled by default).
    pub tls: zero_security::TlsParams,
    /// Optional custom stream connector for bootstrap DNS or socket protection.
    pub connector: Option<TcpConnector>,
    /// Timeout covering TCP connect, TLS handshake, and HTTP CONNECT exchange.
    pub connect_timeout: Duration,
}

impl fmt::Debug for OperaProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OperaProxyConfig")
            .field("server_host", &self.server_host)
            .field("server_port", &self.server_port)
            .field("fake_sni", &self.fake_sni)
            .field("override_host", &self.override_host)
            .field("override_port", &self.override_port)
            .field("has_proxy_auth", &self.proxy_auth.is_some())
            .field("has_connector", &self.connector.is_some())
            .field("connect_timeout", &self.connect_timeout)
            .finish()
    }
}

impl OperaProxyConfig {
    pub fn new(server_host: impl Into<String>, server_port: u16) -> Self {
        let host = server_host.into();
        let tls = zero_security::TlsParams::new(host.clone()).with_alpn(&["http/1.1"]);
        Self {
            server_host: host,
            server_port,
            fake_sni: None,
            override_host: None,
            override_port: None,
            proxy_auth: None,
            user_agent: None,
            tls,
            connector: None,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
        }
    }

    /// Encode username/password as HTTP `Basic` `Proxy-Authorization` header.
    pub fn with_basic_auth(mut self, username: &str, password: &str) -> Self {
        let token =
            base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
        self.proxy_auth = Some(format!("Basic {token}"));
        self
    }

    pub fn with_fake_sni(mut self, sni: impl Into<String>) -> Self {
        self.fake_sni = Some(sni.into());
        self
    }

    pub fn with_override(mut self, host: impl Into<String>, port: u16) -> Self {
        self.override_host = Some(host.into());
        self.override_port = Some(port);
        self
    }

    pub fn with_connector(mut self, connector: TcpConnector) -> Self {
        self.connector = Some(connector);
        self
    }

    /// Effective `(dial_host, dial_port)` used when opening the TCP socket.
    pub fn effective_endpoint(&self) -> (&str, u16) {
        let host = self
            .override_host
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.server_host);
        let port = self.override_port.unwrap_or(self.server_port);
        (host, port)
    }

    /// Effective TLS SNI (`fake_sni` if set and non-empty, otherwise `server_host`).
    pub fn effective_sni(&self) -> &str {
        self.fake_sni
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.server_host)
    }

    fn validate(&self, target_authority: &str) -> Result<(), String> {
        let (dial_host, dial_port) = self.effective_endpoint();
        if dial_host.trim().is_empty() || dial_port == 0 {
            return Err("Opera proxy endpoint is empty or has port 0".into());
        }
        if has_ctl(target_authority) || target_authority.trim().is_empty() {
            return Err("Opera CONNECT target authority is invalid".into());
        }
        if self.effective_sni().trim().is_empty() || has_ctl(self.effective_sni()) {
            return Err("Opera proxy SNI is invalid".into());
        }
        if let Some(auth) = &self.proxy_auth {
            if has_ctl(auth) {
                return Err("Opera proxy_auth header contains control characters".into());
            }
        }
        if let Some(ua) = &self.user_agent {
            if has_ctl(ua) {
                return Err("Opera User-Agent contains control characters".into());
            }
        }
        Ok(())
    }
}

fn has_ctl(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

/// Dial the Opera HTTPS proxy over TLS and issue `CONNECT <target_authority>`,
/// returning the established bidirectional tunnel stream.
pub async fn connect(config: &OperaProxyConfig, target_authority: &str) -> Result<BoxStream, String> {
    config.validate(target_authority)?;
    let (dial_host, dial_port) = config.effective_endpoint();
    let dial_host = dial_host.to_string();
    let sni = config.effective_sni().to_string();
    let mut tls_params = config.tls.clone();
    tls_params.server_name = sni;
    if tls_params.alpn.is_empty() {
        tls_params.alpn = vec![b"http/1.1".to_vec()];
    }

    let attempt = async {
        let raw = match &config.connector {
            Some(connector) => connector(dial_host.clone(), dial_port)
                .await
                .map_err(|e| format!("Opera custom connector ({dial_host}:{dial_port}): {e}"))?,
            None => default_tcp_connect(&dial_host, dial_port).await?,
        };
        let tls = zero_security::connect(raw, &tls_params)
            .await
            .map_err(|e| format!("Opera TLS handshake: {e}"))?;
        connect_over_tls(zero_core::boxed(tls), config, target_authority).await
    };

    tokio::time::timeout(config.connect_timeout, attempt)
        .await
        .map_err(|_| format!("Opera proxy CONNECT timed out after {:?}", config.connect_timeout))?
}

/// Perform only the HTTP/1.1 `CONNECT` handshake on an already-established TLS stream.
pub async fn connect_over_tls(
    mut tls_stream: BoxStream,
    config: &OperaProxyConfig,
    target_authority: &str,
) -> Result<BoxStream, String> {
    config.validate(target_authority)?;
    let target = target_authority.trim();
    let ua = config.user_agent.as_deref().unwrap_or(DEFAULT_USER_AGENT);
    let mut req = format!(
        "CONNECT {target} HTTP/1.1\r\n\
         Host: {target}\r\n\
         User-Agent: {ua}\r\n\
         Proxy-Connection: keep-alive\r\n"
    );
    if let Some(auth) = &config.proxy_auth {
        req.push_str("Proxy-Authorization: ");
        req.push_str(auth.trim());
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    tls_stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("Opera CONNECT write: {e}"))?;
    tls_stream
        .flush()
        .await
        .map_err(|e| format!("Opera CONNECT flush: {e}"))?;

    let (head, leftover) = read_http_head(&mut tls_stream).await?;
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut resp = httparse::Response::new(&mut headers);
    match resp.parse(&head) {
        Ok(httparse::Status::Complete(_)) => {}
        _ => return Err("Opera CONNECT malformed HTTP response".into()),
    }
    let code = resp.code.unwrap_or(0);
    if !(200..=299).contains(&code) {
        return Err(format!("Opera CONNECT rejected with HTTP {code}"));
    }

    Ok(zero_core::boxed(PrefixedStream {
        inner: tls_stream,
        prefix: leftover,
    }))
}

async fn default_tcp_connect(host: &str, port: u16) -> Result<BoxStream, String> {
    let addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("Opera DNS resolve {host}:{port}: {e}"))?;
    let mut last_err = None;
    for addr in addrs {
        match zero_core::platform::connect_protected(addr).await {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(zero_core::boxed(stream));
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(format!(
        "Opera TCP connect {host}:{port} failed: {}",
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
            .map_err(|e| format!("Opera CONNECT read: {e}"))?;
        if n == 0 {
            return Err("Opera proxy closed before HTTP response headers".into());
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
        if buf.len() > MAX_HEADER_BYTES {
            return Err("Opera HTTP response headers exceed 32 KiB".into());
        }
    }
}

struct PrefixedStream {
    inner: BoxStream,
    prefix: BytesMut,
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let take = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix[..take]);
            self.prefix.advance(take);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const TEST_CA: &[u8] = include_bytes!("../../zero-runtime/tests/fixtures/loopback-ca.pem");
    const TEST_CERT: &[u8] = include_bytes!("../../zero-runtime/tests/fixtures/loopback-cert.pem");
    const TEST_KEY: &[u8] = include_bytes!("../../zero-runtime/tests/fixtures/loopback-key.pem");

    #[tokio::test]
    async fn opera_tls_connect_uses_fake_sni_override_auth_and_connector() {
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
            let mut tls = zero_security::server::accept(tcp, server_cfg).await.unwrap();
            let sni = tls.get_ref().1.server_name().map(str::to_string);
            let _ = sni_tx.send(sni);

            let mut head = Vec::new();
            let mut tmp = [0u8; 512];
            loop {
                let n = tls.read(&mut tmp).await.unwrap();
                head.extend_from_slice(&tmp[..n]);
                if head.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&head);
            assert!(text.starts_with("CONNECT example.org:443 HTTP/1.1\r\n"));
            assert!(text.contains("Proxy-Authorization: Basic "));

            tls.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nwelcome")
                .await
                .unwrap();
            tls.flush().await.unwrap();

            let mut buf = [0u8; 9];
            tls.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"opera-req");
            tls.write_all(b"opera-rsp").await.unwrap();
            tls.flush().await.unwrap();
        });

        let connector_called = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&connector_called);
        let connector: TcpConnector = Arc::new(move |host, port| {
            let flag = Arc::clone(&flag);
            Box::pin(async move {
                assert_eq!(host, "127.0.0.1");
                assert_eq!(port, addr.port());
                flag.store(true, Ordering::SeqCst);
                let tcp = tokio::net::TcpStream::connect((host, port)).await?;
                Ok(zero_core::boxed(tcp))
            })
        });

        let mut cfg = OperaProxyConfig::new("opera-proxy.example", 443)
            .with_fake_sni("zray.test")
            .with_override("127.0.0.1", addr.port())
            .with_basic_auth("op-user", "op-pass")
            .with_connector(connector);
        cfg.tls = zero_security::TlsParams::new("unused")
            .with_alpn(&["http/1.1"])
            .with_extra_roots(vec![TEST_CA.to_vec()]);

        let mut tunnel = connect(&cfg, "example.org:443").await.unwrap();
        assert!(connector_called.load(Ordering::SeqCst));
        assert_eq!(sni_rx.await.unwrap().as_deref(), Some("zray.test"));

        let mut welcome = [0u8; 7];
        tunnel.read_exact(&mut welcome).await.unwrap();
        assert_eq!(&welcome, b"welcome");
        tunnel.write_all(b"opera-req").await.unwrap();
        tunnel.flush().await.unwrap();
        let mut rsp = [0u8; 9];
        tunnel.read_exact(&mut rsp).await.unwrap();
        assert_eq!(&rsp, b"opera-rsp");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn opera_rejects_407_and_crlf_injection() {
        let cfg = OperaProxyConfig::new("opera.example", 443);
        let (a, mut b) = tokio::io::duplex(1024);
        let srv = tokio::spawn(async move {
            let mut req = [0u8; 512];
            let _ = b.read(&mut req).await.unwrap();
            b.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                .await
                .unwrap();
        });
        assert!(connect_over_tls(zero_core::boxed(a), &cfg, "example.com:443")
            .await
            .is_err());
        srv.await.unwrap();

        let (a, _b) = tokio::io::duplex(256);
        assert!(connect_over_tls(zero_core::boxed(a), &cfg, "evil.com:443\r\nInject: 1")
            .await
            .is_err());
    }
}

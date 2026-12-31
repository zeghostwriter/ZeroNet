//! NaiveProxy-compatible HTTP/2 `CONNECT` carrier with browser-accurate padding.
//!
//! Uses `h2` over an already-established TLS stream (`zero-security`) so a
//! single multiplexed HTTP/2 connection carries many streams cleanly — low
//! handshake count, low battery usage, and standard HTTPS traffic shape.
//! Compatible with Caddy `forwardproxy` (NaiveProxy) servers.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use base64::Engine as _;
use bytes::{Buf, Bytes, BytesMut};
use http::{Method, Request, StatusCode, Version};
use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zero_core::BoxStream;

const MAX_H2_WRITE_CHUNK: usize = 16 * 1024;

/// Parameters for one NaiveProxy HTTP/2 CONNECT stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NaiveConfig {
    /// Destination `host:port` requested via HTTP/2 `CONNECT`.
    pub target_authority: String,
    /// Optional Basic authentication (`username`, `password`).
    pub auth: Option<(String, String)>,
    /// Enable NaiveProxy padding headers (`padding-type-request`, `padding`).
    pub padding: bool,
}

impl NaiveConfig {
    pub fn new(target_authority: impl Into<String>) -> Self {
        Self {
            target_authority: target_authority.into(),
            auth: None,
            padding: true,
        }
    }

    pub fn with_auth(mut self, user: impl Into<String>, pass: impl Into<String>) -> Self {
        self.auth = Some((user.into(), pass.into()));
        self
    }

    pub fn with_padding(mut self, enabled: bool) -> Self {
        self.padding = enabled;
        self
    }

    fn validate(&self) -> Result<(), String> {
        let target = self.target_authority.trim();
        if target.is_empty() {
            return Err("Naive target authority is empty".into());
        }
        if target.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err("Naive target authority contains invalid characters".into());
        }
        if let Some((user, pass)) = &self.auth {
            if user.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
                || pass.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
            {
                return Err("Naive credentials contain invalid control characters".into());
            }
            if user.contains(':') {
                return Err("Naive username must not contain ':'".into());
            }
        }
        Ok(())
    }
}

/// Generate a NaiveProxy-style non-Huffman ASCII padding header value (`16..=48` bytes).
pub fn generate_padding_header() -> String {
    const NON_INDEXED: &[u8] =
        b"!#$%&()*+,-./:;<=>?@[]^_`{|}~0123456789abcdefghijklmnopqrstuvwxyz";
    let mut rng = rand::thread_rng();
    let len = rng.gen_range(16..=48);
    (0..len)
        .map(|_| NON_INDEXED[rng.gen_range(0..NON_INDEXED.len())] as char)
        .collect()
}

/// Perform the HTTP/2 client handshake over `tls_stream` and spawn the
/// connection driver, returning a reusable multiplexed `SendRequest`.
pub async fn handshake(tls_stream: BoxStream) -> Result<h2::client::SendRequest<Bytes>, String> {
    let (send_req, conn) = h2::client::Builder::new()
        .initial_window_size(1024 * 1024)
        .initial_connection_window_size(2 * 1024 * 1024)
        .enable_push(false)
        .handshake(tls_stream)
        .await
        .map_err(|e| format!("Naive H2 handshake: {e}"))?;

    tokio::spawn(async move {
        if let Err(err) = conn.await {
            tracing::debug!(%err, "Naive H2 connection ended");
        }
    });

    Ok(send_req)
}

/// Open one HTTP/2 `CONNECT` stream on an already-handshaken `SendRequest`.
pub async fn open_stream(
    send_req: &mut h2::client::SendRequest<Bytes>,
    config: &NaiveConfig,
) -> Result<BoxStream, String> {
    config.validate()?;
    let mut req = Request::builder()
        .method(Method::CONNECT)
        .version(Version::HTTP_2)
        .uri(config.target_authority.trim());

    if let Some((user, pass)) = &config.auth {
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        req = req.header("proxy-authorization", format!("Basic {token}"));
    }
    if config.padding {
        req = req
            .header("padding-type-request", "1")
            .header("padding", generate_padding_header());
    }
    let req = req
        .body(())
        .map_err(|e| format!("Naive H2 request build: {e}"))?;

    let (response_fut, send_stream) = send_req
        .send_request(req, false)
        .map_err(|e| format!("Naive H2 send_request: {e}"))?;
    let response = response_fut
        .await
        .map_err(|e| format!("Naive H2 response: {e}"))?;
    if response.status() != StatusCode::OK {
        return Err(format!(
            "Naive H2 CONNECT rejected with HTTP {}",
            response.status()
        ));
    }
    let recv_stream = response.into_body();
    Ok(zero_core::boxed(H2TunnelStream {
        send: send_stream,
        recv: recv_stream,
        read_buf: BytesMut::new(),
        send_capacity_reserved: false,
        shutdown_sent: false,
    }))
}

/// Open one HTTP/2 `CONNECT` tunnel over `tls_stream` to `config.target_authority`.
pub async fn connect(tls_stream: BoxStream, config: &NaiveConfig) -> Result<BoxStream, String> {
    config.validate()?;
    let mut send_req = handshake(tls_stream).await?;
    open_stream(&mut send_req, config).await
}

struct H2TunnelStream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    read_buf: BytesMut,
    send_capacity_reserved: bool,
    shutdown_sent: bool,
}

impl AsyncRead for H2TunnelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let take = self.read_buf.len().min(buf.remaining());
            buf.put_slice(&self.read_buf[..take]);
            self.read_buf.advance(take);
            return Poll::Ready(Ok(()));
        }
        loop {
            match self.recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some(Ok(chunk))) => {
                    if chunk.is_empty() {
                        if self.recv.is_end_stream() {
                            return Poll::Ready(Ok(()));
                        }
                        continue;
                    }
                    let _ = self.recv.flow_control().release_capacity(chunk.len());
                    let take = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..take]);
                    if take < chunk.len() {
                        self.read_buf.extend_from_slice(&chunk[take..]);
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(io::Error::other(err))),
            }
        }
    }
}

impl AsyncWrite for H2TunnelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.shutdown_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Naive H2 stream already shut down",
            )));
        }
        let want = buf.len().min(MAX_H2_WRITE_CHUNK);
        if !self.send_capacity_reserved {
            self.send.reserve_capacity(want);
            self.send_capacity_reserved = true;
        }
        match self.send.poll_capacity(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Naive H2 stream closed",
            ))),
            Poll::Ready(Some(Err(err))) => Poll::Ready(Err(io::Error::other(err))),
            Poll::Ready(Some(Ok(avail))) => {
                self.send_capacity_reserved = false;
                let n = want.min(avail);
                self.send
                    .send_data(Bytes::copy_from_slice(&buf[..n]), false)
                    .map_err(io::Error::other)?;
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.shutdown_sent {
            self.shutdown_sent = true;
            let _ = self.send.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const TEST_CA: &[u8] = include_bytes!("../../zero-runtime/tests/fixtures/loopback-ca.pem");
    const TEST_CERT: &[u8] = include_bytes!("../../zero-runtime/tests/fixtures/loopback-cert.pem");
    const TEST_KEY: &[u8] = include_bytes!("../../zero-runtime/tests/fixtures/loopback-key.pem");

    #[tokio::test]
    async fn naive_h2_connect_with_auth_and_padding_relays_both_ways() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();

        let srv = tokio::spawn(async move {
            let mut h2_srv = h2::server::handshake(server_io).await.unwrap();
            let (tx, mut rx) = tokio::sync::mpsc::channel(4);
            let drive = tokio::spawn(async move {
                while let Some(Ok((req, respond))) = h2_srv.accept().await {
                    if tx.send((req, respond)).await.is_err() {
                        break;
                    }
                }
            });

            let (req, mut respond) = rx.recv().await.unwrap();
            assert_eq!(req.method(), Method::CONNECT);
            assert_eq!(req.uri().authority().unwrap().as_str(), "example.com:443");
            assert!(req.headers().contains_key("proxy-authorization"));
            assert_eq!(req.headers().get("padding-type-request").unwrap(), "1");
            assert!(req.headers().get("padding").unwrap().len() >= 16);

            let mut recv = req.into_body();
            let resp = http::Response::builder()
                .status(StatusCode::OK)
                .header("padding-type-reply", "1")
                .header("padding", generate_padding_header())
                .body(())
                .unwrap();
            let mut send = respond.send_response(resp, false).unwrap();

            let chunk = recv.data().await.unwrap().unwrap();
            assert_eq!(&chunk[..], b"naive-ping");
            send.send_data(Bytes::from_static(b"naive-pong"), true)
                .unwrap();
            let _ = done_rx.await;
            drop(send);
            drop(recv);
            drop(rx);
            drive.abort();
        });

        let cfg = NaiveConfig::new("example.com:443").with_auth("user", "secret");
        let mut tunnel = connect(zero_core::boxed(client_io), &cfg).await.unwrap();
        tunnel.write_all(b"naive-ping").await.unwrap();
        let mut reply = [0u8; 10];
        tunnel.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"naive-pong");
        let _ = done_tx.send(());
        let _ = tunnel.shutdown().await;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), srv).await;
    }

    #[tokio::test]
    async fn naive_tls_loopback_multiplex_and_reject_407() {
        let server_cfg =
            zero_security::server::server_config(TEST_CERT, TEST_KEY, &["h2".into()]).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = zero_security::server::accept(tcp, server_cfg).await.unwrap();
            let mut h2_srv = h2::server::handshake(tls).await.unwrap();
            while let Some(Ok((req, mut respond))) = h2_srv.accept().await {
                let auth_ok = req
                    .headers()
                    .get("proxy-authorization")
                    .and_then(|v| v.to_str().ok())
                    == Some(&format!(
                        "Basic {}",
                        base64::engine::general_purpose::STANDARD.encode("alice:s3cr3t")
                    ));
                if !auth_ok {
                    let resp = http::Response::builder()
                        .status(StatusCode::PROXY_AUTHENTICATION_REQUIRED)
                        .body(())
                        .unwrap();
                    let _ = respond.send_response(resp, true);
                    continue;
                }
                let mut recv = req.into_body();
                let resp = http::Response::builder()
                    .status(StatusCode::OK)
                    .body(())
                    .unwrap();
                let mut send = respond.send_response(resp, false).unwrap();
                tokio::spawn(async move {
                    while let Some(Ok(data)) = recv.data().await {
                        let _ = recv.flow_control().release_capacity(data.len());
                        let _ = send.send_data(data, false);
                    }
                    let _ = send.send_data(Bytes::new(), true);
                });
            }
        });

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tls_params = zero_security::TlsParams::new("zray.test")
            .with_alpn(&["h2"])
            .with_extra_roots(vec![TEST_CA.to_vec()]);
        let tls = zero_security::connect(tcp, &tls_params).await.unwrap();
        let mut h2_client = handshake(zero_core::boxed(tls)).await.unwrap();

        // Wrong credentials get 407.
        let bad = NaiveConfig::new("example.com:443").with_auth("alice", "wrong");
        assert!(open_stream(&mut h2_client, &bad).await.is_err());

        // Two multiplexed streams on the same TLS+H2 session both echo cleanly.
        let good = NaiveConfig::new("example.com:443").with_auth("alice", "s3cr3t");
        let mut s1 = open_stream(&mut h2_client, &good).await.unwrap();
        let mut s2 = open_stream(&mut h2_client, &good).await.unwrap();
        s1.write_all(b"stream-one").await.unwrap();
        s2.write_all(b"stream-two").await.unwrap();
        let mut b1 = [0u8; 10];
        let mut b2 = [0u8; 10];
        s1.read_exact(&mut b1).await.unwrap();
        s2.read_exact(&mut b2).await.unwrap();
        assert_eq!(&b1, b"stream-one");
        assert_eq!(&b2, b"stream-two");
        let _ = s1.shutdown().await;
        let _ = s2.shutdown().await;
        drop(h2_client);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), srv).await;
    }

    #[test]
    fn validates_naive_config_against_invalid_inputs() {
        assert!(NaiveConfig::new("").validate().is_err());
        assert!(NaiveConfig::new("bad host:443").validate().is_err());
        assert!(NaiveConfig::new("ok:443")
            .with_auth("bad:user", "pw")
            .validate()
            .is_err());
        assert!(NaiveConfig::new("ok:443")
            .with_auth("user", "pw\r\nX: 1")
            .validate()
            .is_err());
    }
}

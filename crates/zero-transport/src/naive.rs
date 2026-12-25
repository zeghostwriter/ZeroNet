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

/// Generate a NaiveProxy-style non-Huffman ASCII padding header value (`16..=48` bytes).
pub fn generate_padding_header() -> String {
    const NON_INDEXED: &[u8] = b"!#$%&()*+,-./:;<=>?@[]^_`{|}~0123456789abcdefghijklmnopqrstuvwxyz";
    let mut rng = rand::thread_rng();
    let len = rng.gen_range(16..=48);
    (0..len)
        .map(|_| NON_INDEXED[rng.gen_range(0..NON_INDEXED.len())] as char)
        .collect()
}

/// Open one HTTP/2 `CONNECT` tunnel over `tls_stream` to `config.target_authority`.
pub async fn connect(tls_stream: BoxStream, config: &NaiveConfig) -> Result<BoxStream, String> {
    let (mut send_req, conn) = h2::client::Builder::new()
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

    let mut req = Request::builder()
        .method(Method::CONNECT)
        .version(Version::HTTP_2)
        .uri(config.target_authority.as_str());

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
        return Err(format!("Naive H2 CONNECT rejected with HTTP {}", response.status()));
    }
    let recv_stream = response.into_body();
    Ok(zero_core::boxed(H2TunnelStream {
        send: send_stream,
        recv: recv_stream,
        read_buf: BytesMut::new(),
        send_capacity_reserved: false,
    }))
}

struct H2TunnelStream {
    send: h2::SendStream<Bytes>,
    recv: h2::RecvStream,
    read_buf: BytesMut,
    send_capacity_reserved: bool,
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
        match self.recv.poll_data(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Ready(Some(Ok(chunk))) => {
                let _ = self.recv.flow_control().release_capacity(chunk.len());
                let take = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..take]);
                if take < chunk.len() {
                    self.read_buf.extend_from_slice(&chunk[take..]);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(Err(err))) => Poll::Ready(Err(io::Error::other(err))),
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
        let want = buf.len().min(16 * 1024);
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
        let _ = self.send.send_data(Bytes::new(), true);
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
            assert_eq!(
                req.headers().get("padding-type-request").unwrap(),
                "1"
            );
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

        let cfg = NaiveConfig {
            target_authority: "example.com:443".into(),
            auth: Some(("user".into(), "secret".into())),
            padding: true,
        };
        let mut tunnel = connect(zero_core::boxed(client_io), &cfg).await.unwrap();
        tunnel.write_all(b"naive-ping").await.unwrap();
        let mut reply = [0u8; 10];
        tunnel.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"naive-pong");
        let _ = done_tx.send(());
        let _ = tunnel.shutdown().await;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), srv).await;
    }
}

//! Native Rust WebTunnel client & server transport.
//!
//! WebTunnel mimics a standard HTTPS/HTTP-Upgrade browser request to a covert
//! web path (`GET <secret-path> HTTP/1.1` with `Upgrade: websocket` and a valid
//! `Sec-WebSocket-Key`), then switches directly into a raw bidirectional byte
//! stream inside TLS with zero extra framing overhead. Any active probe hitting
//! the wrong path or missing the upgrade headers receives a realistic static
//! HTTP 404 page from the server side.
//!
//! Works both as a standalone proxy carrier and for native Tor `Bridge
//! webtunnel ...` lines without launching external pluggable-transport binaries.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use base64::Engine as _;
use bytes::{Buf, BytesMut};
use rand::RngCore;
use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use zero_core::BoxStream;

const MAX_HEADER_BYTES: usize = 32 * 1024;
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebTunnelConfig {
    pub host: String,
    pub path: String,
    pub user_agent: Option<String>,
}

impl WebTunnelConfig {
    pub fn new(host: impl Into<String>, path: impl Into<String>) -> Self {
        let mut p = path.into();
        if !p.starts_with('/') {
            p.insert(0, '/');
        }
        Self {
            host: host.into(),
            path: p,
            user_agent: None,
        }
    }
}

/// Parsed Tor `Bridge webtunnel <ip>:<port> <fp> url=https://<host><path> [ver=...]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebTunnelBridge {
    pub addr: String,
    pub port: u16,
    pub fingerprint: Option<String>,
    pub host: String,
    pub path: String,
    pub tls_port: u16,
}

/// Parse either a Tor `Bridge webtunnel ...` line or a `webtunnel://host:port/path` URI.
pub fn parse_bridge_line(line: &str) -> Result<WebTunnelBridge, String> {
    let trimmed = line.trim();
    if let Some(rest) = trimmed
        .strip_prefix("webtunnel://")
        .or_else(|| trimmed.strip_prefix("WEBTUNNEL://"))
    {
        let (authority, path_part) = match rest.split_once('/') {
            Some((a, p)) => (a, format!("/{}", p.split('#').next().unwrap_or(p))),
            None => (rest.split('#').next().unwrap_or(rest), "/".to_string()),
        };
        let (host, port) = split_host_port(authority, 443)?;
        return Ok(WebTunnelBridge {
            addr: host.clone(),
            port,
            fingerprint: None,
            host,
            path: path_part,
            tls_port: port,
        });
    }

    let body = trimmed.strip_prefix("Bridge ").unwrap_or(trimmed).trim();
    let mut parts = body.split_whitespace();
    let pt = parts
        .next()
        .ok_or_else(|| "empty webtunnel bridge line".to_string())?;
    if !pt.eq_ignore_ascii_case("webtunnel") {
        return Err(format!("expected 'webtunnel' transport, found '{pt}'"));
    }
    let endpoint = parts
        .next()
        .ok_or_else(|| "webtunnel bridge missing endpoint".to_string())?;
    let (addr, port) = split_host_port(endpoint, 443)?;
    let mut fingerprint = None;
    let mut url_value = None;
    for token in parts {
        if let Some(u) = token.strip_prefix("url=") {
            url_value = Some(u);
        } else if token.len() == 40 && token.chars().all(|c| c.is_ascii_hexdigit()) {
            fingerprint = Some(token.to_string());
        }
    }
    let url = url_value.ok_or_else(|| "webtunnel bridge missing url=https://...".to_string())?;
    let after_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| "webtunnel url must start with https://".to_string())?;
    let (host_port, path) = match after_scheme.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (after_scheme, "/".to_string()),
    };
    let (host, tls_port) = split_host_port(host_port, 443)?;
    Ok(WebTunnelBridge {
        addr,
        port,
        fingerprint,
        host,
        path,
        tls_port,
    })
}

fn split_host_port(input: &str, default_port: u16) -> Result<(String, u16), String> {
    if let Some(rest) = input.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| "unclosed IPv6 bracket".to_string())?;
        let port = match after.strip_prefix(':') {
            Some(p) => p
                .parse::<u16>()
                .map_err(|_| format!("invalid port '{p}'"))?,
            None => default_port,
        };
        return Ok((host.to_string(), port));
    }
    if let Some((host, p)) = input.rsplit_once(':') {
        if !host.contains(':') {
            let port = p
                .parse::<u16>()
                .map_err(|_| format!("invalid port '{p}'"))?;
            return Ok((host.to_string(), port));
        }
    }
    if input.is_empty() {
        return Err("empty host".into());
    }
    Ok((input.to_string(), default_port))
}

fn ws_accept_key(client_key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(client_key.as_bytes());
    hasher.update(WS_GUID.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
}

/// Client-side WebTunnel upgrade over an already-established TLS stream.
pub async fn connect(mut stream: BoxStream, config: &WebTunnelConfig) -> Result<BoxStream, String> {
    let mut nonce = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce);
    let key = base64::engine::general_purpose::STANDARD.encode(nonce);
    let ua = config
        .user_agent
        .as_deref()
        .unwrap_or("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36");
    let path = if config.path.starts_with('/') {
        config.path.as_str()
    } else {
        "/"
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {}\r\n\
         User-Agent: {ua}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n",
        config.host
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("WebTunnel write request: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("WebTunnel flush: {e}"))?;

    let (head, leftover) = read_http_head(&mut stream).await?;
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut resp = httparse::Response::new(&mut headers);
    match resp.parse(&head) {
        Ok(httparse::Status::Complete(_)) => {}
        _ => return Err("WebTunnel malformed HTTP response".into()),
    }
    if resp.code != Some(101) {
        return Err(format!(
            "WebTunnel upgrade rejected with HTTP {}",
            resp.code.unwrap_or(0)
        ));
    }
    Ok(zero_core::boxed(PrefixedStream {
        inner: stream,
        prefix: leftover,
    }))
}

/// Server-side WebTunnel acceptor. Any request that does not match `config.path`
/// or lacks the Upgrade header receives a clean HTTP 404 decoy response so
/// active censorship probers see an ordinary web server.
pub async fn accept(mut stream: BoxStream, config: &WebTunnelConfig) -> Result<BoxStream, String> {
    let (head, leftover) = read_http_head(&mut stream).await?;
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);
    let parsed_ok = matches!(req.parse(&head), Ok(httparse::Status::Complete(_)));
    let method_ok = req.method == Some("GET");
    let path_ok = req.path.is_some_and(|p| p == config.path);

    let mut has_upgrade = false;
    let mut client_key: Option<&str> = None;
    for h in req.headers.iter() {
        if h.name.eq_ignore_ascii_case("upgrade")
            && std::str::from_utf8(h.value)
                .map(|v| v.eq_ignore_ascii_case("websocket"))
                .unwrap_or(false)
        {
            has_upgrade = true;
        } else if h.name.eq_ignore_ascii_case("sec-websocket-key") {
            client_key = std::str::from_utf8(h.value).ok().map(str::trim);
        }
    }

    if !parsed_ok || !method_ok || !path_ok || !has_upgrade {
        let decoy = b"HTTP/1.1 404 Not Found\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 47\r\nConnection: close\r\n\r\n<html><body><h1>404 Not Found</h1></body></html>";
        let _ = stream.write_all(decoy).await;
        let _ = stream.flush().await;
        return Err("WebTunnel rejected non-matching request with 404 decoy".into());
    }

    let accept_hdr = client_key
        .map(|k| format!("Sec-WebSocket-Accept: {}\r\n", ws_accept_key(k)))
        .unwrap_or_default();
    let reply = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         {accept_hdr}\r\n"
    );
    stream
        .write_all(reply.as_bytes())
        .await
        .map_err(|e| format!("WebTunnel write 101: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("WebTunnel flush 101: {e}"))?;

    Ok(zero_core::boxed(PrefixedStream {
        inner: stream,
        prefix: leftover,
    }))
}

async fn read_http_head(stream: &mut BoxStream) -> Result<(Vec<u8>, BytesMut), String> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("WebTunnel read: {e}"))?;
        if n == 0 {
            return Err("WebTunnel peer closed before end of HTTP headers".into());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let leftover = BytesMut::from(&buf[pos + 4..]);
            buf.truncate(pos + 4);
            return Ok((buf, leftover));
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err("WebTunnel HTTP headers exceed 32 KiB".into());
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn parses_tor_bridge_and_uri_lines() {
        let b = parse_bridge_line(
            "Bridge webtunnel [2001:db8::1]:443 0123456789ABCDEF0123456789ABCDEF01234567 url=https://example.org/secret-path ver=0.0.1",
        )
        .unwrap();
        assert_eq!(b.addr, "2001:db8::1");
        assert_eq!(b.port, 443);
        assert_eq!(b.host, "example.org");
        assert_eq!(b.path, "/secret-path");
        assert!(b.fingerprint.is_some());

        let u = parse_bridge_line("webtunnel://cdn.example.net:8443/live/stream#Iran").unwrap();
        assert_eq!(u.host, "cdn.example.net");
        assert_eq!(u.port, 8443);
        assert_eq!(u.path, "/live/stream");
    }

    #[tokio::test]
    async fn webtunnel_roundtrip_and_active_probe_404_decoy() {
        let cfg = WebTunnelConfig::new("mirror.example.com", "/assets/chunk-9f2a");
        let (a, b) = tokio::io::duplex(8192);
        let c_cfg = cfg.clone();
        let s_cfg = cfg.clone();

        let server = tokio::spawn(async move {
            let mut s = accept(zero_core::boxed(b), &s_cfg).await.unwrap();
            let mut buf = [0u8; 11];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello iran!");
            s.write_all(b"pong!").await.unwrap();
            s.flush().await.unwrap();
        });

        let mut c = connect(zero_core::boxed(a), &c_cfg).await.unwrap();
        c.write_all(b"hello iran!").await.unwrap();
        c.flush().await.unwrap();
        let mut reply = [0u8; 5];
        c.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong!");
        server.await.unwrap();

        // Active prober hitting `/` gets HTTP 404 decoy.
        let (mut probe, srv) = tokio::io::duplex(4096);
        let s_task = tokio::spawn(async move { accept(zero_core::boxed(srv), &cfg).await });
        probe
            .write_all(b"GET / HTTP/1.1\r\nHost: mirror.example.com\r\n\r\n")
            .await
            .unwrap();
        let mut out = Vec::new();
        probe.read_to_end(&mut out).await.unwrap();
        assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 404 Not Found"));
        assert!(s_task.await.unwrap().is_err());
    }
}

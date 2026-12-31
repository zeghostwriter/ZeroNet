//! Outline Shadowsocks prefix obfuscation presets and `ssconf://` URL helpers.
//!
//! Outline's prefix obfuscation prepends a short decoy protocol header before
//! the first Shadowsocks TCP salt byte so stateless DPI sees a plausible TLS,
//! HTTP, or SSH opening instead of uniform high-entropy ciphertext.

use std::fmt::Write as _;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Maximum accepted length for a custom Outline prefix byte sequence.
pub const MAX_OUTLINE_PREFIX_LEN: usize = 256;

/// Leading byte prefix prepended to the first Shadowsocks outbound write.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum OutlinePrefixPreset {
    #[default]
    None,
    TlsHello,
    HttpPost,
    HttpGet,
    Ssh,
    Custom(Vec<u8>),
}

/// TLS ClientHello record header prefix (type=Handshake, legacy TLS 1.0, len=1500).
pub const PREFIX_TLS_HELLO: &[u8] = &[0x16, 0x03, 0x01, 0x05, 0xdc];
/// HTTP/1.1 POST request-line prefix.
pub const PREFIX_HTTP_POST: &[u8] = b"POST / HTTP/1.1\r\n";
/// HTTP/1.1 GET request-line prefix.
pub const PREFIX_HTTP_GET: &[u8] = b"GET / HTTP/1.1\r\n";
/// SSH banner prefix.
pub const PREFIX_SSH: &[u8] = b"SSH-2.0-OpenSSH_9.0\r\n";

impl OutlinePrefixPreset {
    /// Exact bytes prepended before the Shadowsocks salt.
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::None => &[],
            Self::TlsHello => PREFIX_TLS_HELLO,
            Self::HttpPost => PREFIX_HTTP_POST,
            Self::HttpGet => PREFIX_HTTP_GET,
            Self::Ssh => PREFIX_SSH,
            Self::Custom(bytes) => bytes.as_slice(),
        }
    }

    /// Canonical name for configuration and UI display.
    pub fn name(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::TlsHello => "tls_hello",
            Self::HttpPost => "http_post",
            Self::HttpGet => "http_get",
            Self::Ssh => "ssh",
            Self::Custom(_) => "custom",
        }
    }

    pub fn is_empty(&self) -> bool {
        self.as_bytes().is_empty()
    }

    /// Parse a preset name (`none`, `tls_hello`, `http_post`, `http_get`, `ssh`)
    /// or a custom byte spec (`hex:<bytes>`, `raw:<text>`, `pct:<percent-encoded>`).
    pub fn parse(input: &str) -> Result<Self, String> {
        let trimmed = input.trim();
        let lower = trimmed.to_ascii_lowercase();
        match lower.as_str() {
            "" | "none" | "off" | "disabled" => return Ok(Self::None),
            "tls" | "tls-hello" | "tls_hello" | "tlshello" | "clienthello" => {
                return Ok(Self::TlsHello)
            }
            "http-post" | "http_post" | "httppost" | "post" => return Ok(Self::HttpPost),
            "http-get" | "http_get" | "httpget" | "get" => return Ok(Self::HttpGet),
            "ssh" => return Ok(Self::Ssh),
            _ => {}
        }

        if let Some(hex_body) = strip_prefix_ci(trimmed, "hex:") {
            let compact: String = hex_body
                .chars()
                .filter(|c| !c.is_ascii_whitespace() && *c != ':')
                .collect();
            let bytes = hex::decode(&compact)
                .map_err(|e| format!("invalid hex Outline prefix: {e}"))?;
            return Self::from_custom_bytes(bytes);
        }
        if let Some(raw_body) = strip_prefix_ci(trimmed, "raw:") {
            return Self::from_custom_bytes(unescape_prefix(raw_body)?);
        }
        if let Some(pct_body) = strip_prefix_ci(trimmed, "pct:") {
            return Self::from_custom_bytes(parse_percent_encoded_prefix(pct_body)?);
        }
        if trimmed.contains("\\x") || trimmed.contains("\\r") || trimmed.contains("\\n") {
            return Self::from_custom_bytes(unescape_prefix(trimmed)?);
        }

        Err(format!("unknown Outline prefix preset '{trimmed}'"))
    }

    /// Build a validated custom prefix (normalizing empty bytes to [`Self::None`]).
    pub fn from_custom_bytes(bytes: Vec<u8>) -> Result<Self, String> {
        if bytes.is_empty() {
            return Ok(Self::None);
        }
        if bytes.len() > MAX_OUTLINE_PREFIX_LEN {
            return Err(format!(
                "Outline prefix length {} exceeds maximum {MAX_OUTLINE_PREFIX_LEN}",
                bytes.len()
            ));
        }
        Ok(Self::Custom(bytes))
    }

    /// Prepend this prefix to `payload` for the initial outbound write.
    pub fn prepend_to(&self, payload: &[u8]) -> Vec<u8> {
        prepend_prefix(self, payload)
    }

    /// Encode this prefix in Outline URI `prefix=` percent-encoded form.
    pub fn to_percent_encoded(&self) -> String {
        encode_percent_prefix(self.as_bytes())
    }
}

/// Prepend `prefix` bytes ahead of an initial Shadowsocks outbound payload.
pub fn prepend_prefix(prefix: &OutlinePrefixPreset, payload: &[u8]) -> Vec<u8> {
    let p = prefix.as_bytes();
    let mut out = Vec::with_capacity(p.len() + payload.len());
    out.extend_from_slice(p);
    out.extend_from_slice(payload);
    out
}

/// Prepend `prefix` only once (tracked via `prefix_sent`) to an outbound write.
pub fn apply_prefix_once(
    prefix: &OutlinePrefixPreset,
    prefix_sent: &mut bool,
    payload: &[u8],
) -> Vec<u8> {
    if *prefix_sent || prefix.is_empty() {
        return payload.to_vec();
    }
    *prefix_sent = true;
    prepend_prefix(prefix, payload)
}

/// Decode an Outline `ss://` query `prefix=` byte sequence (`%XX` -> raw byte).
pub fn parse_percent_encoded_prefix(raw: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(raw.len());
    let b = raw.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len() {
                return Err("truncated percent-escape in Outline prefix".into());
            }
            let h = std::str::from_utf8(&b[i + 1..i + 3])
                .map_err(|_| "invalid percent-escape in Outline prefix".to_string())?;
            let byte = u8::from_str_radix(h, 16)
                .map_err(|_| format!("invalid hex escape '%{h}' in Outline prefix"))?;
            out.push(byte);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    if out.len() > MAX_OUTLINE_PREFIX_LEN {
        return Err(format!(
            "Outline prefix length {} exceeds maximum {MAX_OUTLINE_PREFIX_LEN}",
            out.len()
        ));
    }
    Ok(out)
}

/// Encode raw prefix bytes as an Outline URI `prefix=` query value.
pub fn encode_percent_prefix(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &byte in bytes {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Parsed and validated `ssconf://` dynamic access key URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsConfUrl {
    pub host: String,
    pub port: Option<u16>,
    pub path: String,
    pub query: Option<String>,
    pub fragment: Option<String>,
}

impl SsConfUrl {
    /// Convert `ssconf://...` to its fetchable `https://...` URL.
    pub fn to_https_url(&self) -> String {
        let mut out = String::from("https://");
        if self.host.contains(':') && !self.host.starts_with('[') {
            out.push('[');
            out.push_str(&self.host);
            out.push(']');
        } else {
            out.push_str(&self.host);
        }
        if let Some(port) = self.port {
            let _ = write!(out, ":{port}");
        }
        out.push_str(&self.path);
        if let Some(q) = &self.query {
            out.push('?');
            out.push_str(q);
        }
        if let Some(f) = &self.fragment {
            out.push('#');
            out.push_str(f);
        }
        out
    }
}

/// Parse and validate an Outline `ssconf://` dynamic access key URL.
pub fn parse_ssconf_url(raw: &str) -> Result<SsConfUrl, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("ssconf URL is empty".into());
    }
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("ssconf URL contains whitespace or control characters".into());
    }
    let rest = strip_prefix_ci(trimmed, "ssconf://")
        .ok_or_else(|| "URL must start with ssconf://".to_string())?;

    let (without_frag, fragment) = match rest.split_once('#') {
        Some((before, f)) => (before, Some(f.to_string()).filter(|s| !s.is_empty())),
        None => (rest, None),
    };
    let (without_query, query) = match without_frag.split_once('?') {
        Some((before, q)) => (before, Some(q.to_string()).filter(|s| !s.is_empty())),
        None => (without_frag, None),
    };
    let (authority, path) = match without_query.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (without_query, "/".to_string()),
    };
    if authority.is_empty() {
        return Err("ssconf URL missing host".into());
    }
    if authority.contains('@') {
        return Err("ssconf URL must not embed userinfo credentials".into());
    }

    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let (v6, tail) = after_open
            .split_once(']')
            .ok_or_else(|| "unterminated IPv6 host in ssconf URL".to_string())?;
        if v6.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(format!("invalid IPv6 host '{v6}' in ssconf URL"));
        }
        let port = if tail.is_empty() {
            None
        } else if let Some(p_str) = tail.strip_prefix(':') {
            Some(parse_nonzero_port(p_str)?)
        } else {
            return Err("invalid port suffix after IPv6 host in ssconf URL".into());
        };
        (v6.to_string(), port)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err("unbracketed IPv6 host in ssconf URL".into());
        }
        (h.to_string(), Some(parse_nonzero_port(p_str)?))
    } else {
        (authority.to_string(), None)
    };

    if host.is_empty()
        || (!host.contains(':')
            && (!host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
                || host.starts_with('.')
                || host.ends_with('.')
                || host.contains("..")))
    {
        return Err(format!("invalid host '{host}' in ssconf URL"));
    }

    Ok(SsConfUrl {
        host,
        port,
        path,
        query,
        fragment,
    })
}

/// Return `Ok(())` iff `raw` is a syntactically valid `ssconf://` URL.
pub fn validate_ssconf_url(raw: &str) -> Result<(), String> {
    parse_ssconf_url(raw).map(|_| ())
}

/// Stream wrapper that prepends an [`OutlinePrefixPreset`] ahead of the very
/// first non-empty outbound write (coalesced into one write call).
pub struct OutlinePrefixStream<S> {
    inner: S,
    prefix: Vec<u8>,
    sent: bool,
}

impl<S> OutlinePrefixStream<S> {
    pub fn new(inner: S, preset: &OutlinePrefixPreset) -> Self {
        let prefix = preset.as_bytes().to_vec();
        let sent = prefix.is_empty();
        Self {
            inner,
            prefix,
            sent,
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for OutlinePrefixStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.sent || buf.is_empty() {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        let mut combined = Vec::with_capacity(this.prefix.len() + buf.len());
        combined.extend_from_slice(&this.prefix);
        combined.extend_from_slice(buf);
        match Pin::new(&mut this.inner).poll_write(cx, &combined) {
            Poll::Ready(Ok(written)) => {
                if written <= this.prefix.len() {
                    this.prefix.drain(..written);
                    Poll::Ready(Ok(0))
                } else {
                    let payload_written = written - this.prefix.len();
                    this.prefix.clear();
                    this.sent = true;
                    Poll::Ready(Ok(payload_written))
                }
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for OutlinePrefixStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

fn parse_nonzero_port(s: &str) -> Result<u16, String> {
    let port = s
        .parse::<u16>()
        .map_err(|_| format!("invalid port '{s}' in ssconf URL"))?;
    if port == 0 {
        return Err("port 0 is not allowed in ssconf URL".into());
    }
    Ok(port)
}

fn strip_prefix_ci<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    if input.len() >= prefix.len()
        && input.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
    {
        Some(&input[prefix.len()..])
    } else {
        None
    }
}

fn unescape_prefix(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(input.len());
    let b = input.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' {
            if i + 1 >= b.len() {
                return Err("trailing backslash in Outline prefix".into());
            }
            match b[i + 1] {
                b'r' => {
                    out.push(b'\r');
                    i += 2;
                }
                b'n' => {
                    out.push(b'\n');
                    i += 2;
                }
                b't' => {
                    out.push(b'\t');
                    i += 2;
                }
                b'\\' => {
                    out.push(b'\\');
                    i += 2;
                }
                b'x' => {
                    if i + 3 >= b.len() {
                        return Err("truncated \\x escape in Outline prefix".into());
                    }
                    let h = std::str::from_utf8(&b[i + 2..i + 4])
                        .map_err(|_| "invalid \\x escape in Outline prefix".to_string())?;
                    let byte = u8::from_str_radix(h, 16)
                        .map_err(|_| format!("invalid hex escape '\\x{h}'"))?;
                    out.push(byte);
                    i += 4;
                }
                other => return Err(format!("unsupported escape '\\{}'", other as char)),
            }
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn parses_named_and_custom_presets() {
        assert_eq!(OutlinePrefixPreset::parse("none").unwrap(), OutlinePrefixPreset::None);
        assert_eq!(OutlinePrefixPreset::parse("TLS-Hello").unwrap(), OutlinePrefixPreset::TlsHello);
        assert_eq!(OutlinePrefixPreset::parse("http_post").unwrap(), OutlinePrefixPreset::HttpPost);
        assert_eq!(OutlinePrefixPreset::parse("get").unwrap(), OutlinePrefixPreset::HttpGet);
        assert_eq!(OutlinePrefixPreset::parse("SSH").unwrap(), OutlinePrefixPreset::Ssh);

        assert_eq!(OutlinePrefixPreset::TlsHello.as_bytes(), PREFIX_TLS_HELLO);
        assert_eq!(OutlinePrefixPreset::HttpPost.as_bytes(), b"POST / HTTP/1.1\r\n");
        assert_eq!(OutlinePrefixPreset::HttpGet.as_bytes(), b"GET / HTTP/1.1\r\n");
        assert_eq!(OutlinePrefixPreset::Ssh.as_bytes(), b"SSH-2.0-OpenSSH_9.0\r\n");

        let custom_hex = OutlinePrefixPreset::parse("hex:16 03 01 00 20").unwrap();
        assert_eq!(custom_hex.as_bytes(), &[0x16, 0x03, 0x01, 0x00, 0x20]);
        assert_eq!(custom_hex.name(), "custom");

        let custom_raw = OutlinePrefixPreset::parse(r"raw:GET /a\r\n").unwrap();
        assert_eq!(custom_raw.as_bytes(), b"GET /a\r\n");

        let custom_esc = OutlinePrefixPreset::parse(r"\x16\x03\x01").unwrap();
        assert_eq!(custom_esc.as_bytes(), &[0x16, 0x03, 0x01]);

        let pct = OutlinePrefixPreset::TlsHello.to_percent_encoded();
        assert_eq!(parse_percent_encoded_prefix(&pct).unwrap(), PREFIX_TLS_HELLO);
        assert_eq!(OutlinePrefixPreset::parse(&format!("pct:{pct}")).unwrap().as_bytes(), PREFIX_TLS_HELLO);

        assert!(OutlinePrefixPreset::parse("unknown_preset").is_err());
        assert!(OutlinePrefixPreset::from_custom_bytes(vec![0u8; MAX_OUTLINE_PREFIX_LEN + 1]).is_err());
        assert!(parse_percent_encoded_prefix("%1").is_err());
        assert!(parse_percent_encoded_prefix("%ZZ").is_err());
    }

    #[test]
    fn parses_and_validates_ssconf_urls() {
        let parsed =
            parse_ssconf_url("ssconf://s3.example.org:8443/keys/alpha.json?v=1#Primary").unwrap();
        assert_eq!(parsed.host, "s3.example.org");
        assert_eq!(parsed.port, Some(8443));
        assert_eq!(parsed.path, "/keys/alpha.json");
        assert_eq!(parsed.query.as_deref(), Some("v=1"));
        assert_eq!(parsed.fragment.as_deref(), Some("Primary"));
        assert_eq!(
            parsed.to_https_url(),
            "https://s3.example.org:8443/keys/alpha.json?v=1#Primary"
        );

        let v6 = parse_ssconf_url("SSCONF://[2001:db8::1]/k").unwrap();
        assert_eq!(v6.to_https_url(), "https://[2001:db8::1]/k");
        assert!(validate_ssconf_url("ssconf://example.org").is_ok());

        assert!(validate_ssconf_url("https://example.org/key").is_err());
        assert!(validate_ssconf_url("ssconf://").is_err());
        assert!(validate_ssconf_url("ssconf://user:pass@example.org/key").is_err());
        assert!(validate_ssconf_url("ssconf://example.org:0/key").is_err());
        assert!(validate_ssconf_url("ssconf://example.org:99999/key").is_err());
        assert!(validate_ssconf_url("ssconf://bad host.org/key").is_err());
        assert!(validate_ssconf_url("ssconf://[not-v6]/key").is_err());
        assert!(validate_ssconf_url("ssconf://example..org/key").is_err());
    }

    #[test]
    fn prepend_and_once_helpers() {
        let mut sent = false;
        let first = apply_prefix_once(&OutlinePrefixPreset::HttpGet, &mut sent, b"SALT");
        assert_eq!(first, b"GET / HTTP/1.1\r\nSALT");
        assert!(sent);
        let second = apply_prefix_once(&OutlinePrefixPreset::HttpGet, &mut sent, b"DATA");
        assert_eq!(second, b"DATA");
        assert_eq!(prepend_prefix(&OutlinePrefixPreset::None, b"RAW"), b"RAW");
    }

    #[tokio::test]
    async fn prefix_stream_prepends_only_first_write() {
        let (client, mut server) = tokio::io::duplex(256);
        let mut wrapped = OutlinePrefixStream::new(client, &OutlinePrefixPreset::TlsHello);
        wrapped.write_all(b"SALT").await.unwrap();
        wrapped.write_all(b"PAYLOAD").await.unwrap();
        wrapped.shutdown().await.unwrap();

        let mut received = Vec::new();
        server.read_to_end(&mut received).await.unwrap();
        let mut expected = PREFIX_TLS_HELLO.to_vec();
        expected.extend_from_slice(b"SALTPAYLOAD");
        assert_eq!(received, expected);
    }
}

//! Native Telegram MTProto / FakeTLS proxy link parser and handshake helper.
//!
//! Supports standard `tg://proxy?server=...&port=...&secret=...` and
//! `https://t.me/proxy?...` emergency links with:
//! - plain 16-byte hex secrets,
//! - `dd` random-padding secrets (`17` bytes),
//! - `ee` FakeTLS secrets (`1 + 16` bytes + UTF-8 decoy SNI domain),
//! plus a compact FakeTLS ClientHello builder (TLS 1.3 record framing with
//! HMAC-SHA256 authenticated ClientRandom + timestamp).

use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Decoded MTProto proxy secret mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MtprotoSecret {
    Plain([u8; 16]),
    PaddedDd([u8; 16]),
    FakeTlsEe { secret: [u8; 16], sni: String },
}

/// Parsed Telegram emergency proxy endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtprotoProxy {
    pub server: String,
    pub port: u16,
    pub secret: MtprotoSecret,
}

impl MtprotoProxy {
    /// Parse `tg://proxy?server=...&port=...&secret=...` or `https://t.me/proxy?...`.
    pub fn parse_link(link: &str) -> Result<Self, String> {
        let trimmed = link.trim();
        let query = trimmed
            .strip_prefix("tg://proxy?")
            .or_else(|| trimmed.strip_prefix("https://t.me/proxy?"))
            .or_else(|| trimmed.strip_prefix("http://t.me/proxy?"))
            .ok_or_else(|| "not a tg://proxy or https://t.me/proxy link".to_string())?;

        let mut server = None;
        let mut port = None;
        let mut secret_raw = None;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let v = percent_decode(v);
                match k {
                    "server" => server = Some(v),
                    "port" => port = v.parse::<u16>().ok(),
                    "secret" => secret_raw = Some(v),
                    _ => {}
                }
            }
        }
        let server = server
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "MTProto link missing server".to_string())?;
        let port = port.ok_or_else(|| "MTProto link missing valid port".to_string())?;
        let secret_str = secret_raw
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "MTProto link missing secret".to_string())?;
        let secret = parse_secret(&secret_str)?;
        Ok(Self {
            server,
            port,
            secret,
        })
    }

    pub fn mode_label(&self) -> &'static str {
        match self.secret {
            MtprotoSecret::Plain(_) => "plain",
            MtprotoSecret::PaddedDd(_) => "dd-padded",
            MtprotoSecret::FakeTlsEe { .. } => "ee-faketls",
        }
    }

    pub fn sni(&self) -> Option<&str> {
        match &self.secret {
            MtprotoSecret::FakeTlsEe { sni, .. } => Some(sni.as_str()),
            _ => None,
        }
    }
}

/// Decode hex or URL-safe base64 Telegram MTProto secrets.
pub fn parse_secret(raw: &str) -> Result<MtprotoSecret, String> {
    let trimmed = raw.trim();
    let bytes = if trimmed.len().is_multiple_of(2)
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        hex::decode(trimmed).map_err(|e| format!("invalid hex MTProto secret: {e}"))?
    } else {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(trimmed.trim_end_matches('='))
            .or_else(|_| {
                base64::engine::general_purpose::STANDARD_NO_PAD
                    .decode(trimmed.trim_end_matches('='))
            })
            .map_err(|e| format!("invalid base64 MTProto secret: {e}"))?
    };

    if bytes.len() == 16 {
        let mut key = [0u8; 16];
        key.copy_from_slice(&bytes);
        return Ok(MtprotoSecret::Plain(key));
    }
    if bytes.len() == 17 && bytes[0] == 0xdd {
        let mut key = [0u8; 16];
        key.copy_from_slice(&bytes[1..17]);
        return Ok(MtprotoSecret::PaddedDd(key));
    }
    if bytes.len() > 17 && bytes[0] == 0xee {
        let mut key = [0u8; 16];
        key.copy_from_slice(&bytes[1..17]);
        let sni = String::from_utf8(bytes[17..].to_vec())
            .map_err(|_| "MTProto FakeTLS SNI is not valid UTF-8".to_string())?;
        if sni.is_empty() {
            return Err("MTProto FakeTLS secret has empty SNI".into());
        }
        return Ok(MtprotoSecret::FakeTlsEe { secret: key, sni });
    }
    Err(format!(
        "unsupported MTProto secret length {} (expected 16, 17 with 0xdd, or >17 with 0xee)",
        bytes.len()
    ))
}

/// Build an authenticated MTProto FakeTLS (`0xee`) TLS 1.3 ClientHello record.
///
/// The 32-byte `ClientRandom` is derived by computing `HMAC-SHA256(secret, hello)`
/// with a zeroed `ClientRandom` field, then XOR-ing the last 4 bytes with the
/// little-endian Unix timestamp — matching Telegram's FakeTLS proxy specification.
pub fn build_faketls_client_hello(
    secret: &[u8; 16],
    sni: &str,
    unix_secs: u32,
) -> Result<Vec<u8>, String> {
    if sni.is_empty() || sni.len() > 253 {
        return Err("invalid FakeTLS SNI length".into());
    }
    let mut session_id = [0u8; 32];
    let mut key_share = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut session_id);
    rand::thread_rng().fill_bytes(&mut key_share);

    // Extensions: SNI + supported_versions(TLS 1.3) + key_share(x25519).
    let mut exts = Vec::with_capacity(sni.len() + 96);
    // server_name (0x0000)
    let sni_bytes = sni.as_bytes();
    let list_len = (sni_bytes.len() + 3) as u16;
    let ext_len = list_len + 2;
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&ext_len.to_be_bytes());
    exts.extend_from_slice(&list_len.to_be_bytes());
    exts.push(0x00); // host_name
    exts.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni_bytes);
    // supported_versions (0x002b): TLS 1.3 + TLS 1.2
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);
    // key_share (0x0033): x25519 (0x001d)
    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    exts.extend_from_slice(&key_share);

    // Handshake body (ClientHello)
    let mut body = Vec::with_capacity(128 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    let random_offset_in_body = body.len();
    body.extend_from_slice(&[0u8; 32]); // placeholder ClientRandom
    body.push(32);
    body.extend_from_slice(&session_id);
    // Cipher suites (TLS 1.3 modern Chrome set)
    let ciphers: &[u8] = &[
        0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2b, 0xc0, 0x2f, 0xcc, 0xa9,
    ];
    body.extend_from_slice(&(ciphers.len() as u16).to_be_bytes());
    body.extend_from_slice(ciphers);
    body.extend_from_slice(&[0x01, 0x00]); // legacy_compression_methods: null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // Build TLS Handshake record carrying the ClientHello.
    let mut record = Vec::with_capacity(5 + 4 + body.len());
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    let hs_len = 4 + body.len();
    record.extend_from_slice(&(hs_len as u16).to_be_bytes());
    record.push(0x01); // ClientHello
    let bl = body.len();
    record.extend_from_slice(&[(bl >> 16) as u8, (bl >> 8) as u8, bl as u8]);
    let random_offset = record.len() + random_offset_in_body;
    record.extend_from_slice(&body);

    let mut mac =
        HmacSha256::new_from_slice(secret).map_err(|e| format!("FakeTLS HMAC init: {e}"))?;
    mac.update(&record);
    let mut digest: [u8; 32] = mac.finalize().into_bytes().into();
    let ts = unix_secs.to_le_bytes();
    for i in 0..4 {
        digest[28 + i] ^= ts[i];
    }
    record[random_offset..random_offset + 32].copy_from_slice(&digest);
    Ok(record)
}

/// Verify a FakeTLS ClientHello record and recover its embedded Unix timestamp.
pub fn verify_faketls_client_hello(secret: &[u8; 16], record: &[u8]) -> Option<u32> {
    if record.len() < 43 || record[0] != 0x16 || record[5] != 0x01 {
        return None;
    }
    let mut zeroed = record.to_vec();
    let sent_random: [u8; 32] = record[11..43].try_into().ok()?;
    zeroed[11..43].fill(0);
    let mut mac = HmacSha256::new_from_slice(secret).ok()?;
    mac.update(&zeroed);
    let expected: [u8; 32] = mac.finalize().into_bytes().into();
    if expected[..28] != sent_random[..28] {
        return None;
    }
    let mut ts = [0u8; 4];
    for i in 0..4 {
        ts[i] = sent_random[28 + i] ^ expected[28 + i];
    }
    Some(u32::from_le_bytes(ts))
}

fn percent_decode(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(hex_str) = std::str::from_utf8(&b[i + 1..i + 3]) {
                if let Ok(v) = u8::from_str_radix(hex_str, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_dd_and_ee_faketls_links() {
        let sni_hex = hex::encode("www.cloudflare.com");
        let link = format!(
            "tg://proxy?server=198.51.100.7&port=443&secret=ee00112233445566778899aabbccddeeff{sni_hex}"
        );
        let parsed = MtprotoProxy::parse_link(&link).unwrap();
        assert_eq!(parsed.server, "198.51.100.7");
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.mode_label(), "ee-faketls");
        assert_eq!(parsed.sni(), Some("www.cloudflare.com"));

        let dd = MtprotoProxy::parse_link(
            "https://t.me/proxy?server=203.0.113.5&port=8443&secret=dd00112233445566778899aabbccddeeff",
        )
        .unwrap();
        assert_eq!(dd.mode_label(), "dd-padded");

        let plain = MtprotoProxy::parse_link(
            "http://t.me/proxy?server=192.0.2.1&port=443&secret=00112233445566778899aabbccddeeff",
        )
        .unwrap();
        assert_eq!(plain.mode_label(), "plain");
        assert_eq!(plain.sni(), None);
    }

    #[test]
    fn parses_base64_and_rejects_bad_secrets() {
        use base64::Engine as _;
        let mut ee = vec![0xee];
        ee.extend_from_slice(&[0x11; 16]);
        ee.extend_from_slice(b"example.com");
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&ee);
        assert_eq!(
            parse_secret(&b64).unwrap(),
            MtprotoSecret::FakeTlsEe {
                secret: [0x11; 16],
                sni: "example.com".into()
            }
        );

        let b64_std = base64::engine::general_purpose::STANDARD.encode([0x22; 16]);
        assert_eq!(parse_secret(&b64_std).unwrap(), MtprotoSecret::Plain([0x22; 16]));

        assert!(parse_secret("001122").is_err());
        assert!(parse_secret(&format!("ee{}", "00".repeat(16))).is_err());
        assert!(parse_secret(&format!("ee{}fffe", "00".repeat(16))).is_err());
        assert!(parse_secret(&format!("aa{}", "00".repeat(16))).is_err());
    }

    #[test]
    fn rejects_malformed_links_and_decodes_percent() {
        assert!(MtprotoProxy::parse_link("tg://other?server=1.2.3.4&port=443&secret=00").is_err());
        assert!(MtprotoProxy::parse_link("tg://proxy?port=443&secret=00").is_err());
        assert!(MtprotoProxy::parse_link("tg://proxy?server=1.2.3.4&port=abc&secret=00").is_err());
        assert!(MtprotoProxy::parse_link("tg://proxy?server=1.2.3.4&port=443").is_err());

        let link = "tg://proxy?server=proxy%2eexample%2ecom&port=443&secret=00112233445566778899aabbccddeeff";
        assert_eq!(MtprotoProxy::parse_link(link).unwrap().server, "proxy.example.com");
    }

    #[test]
    fn faketls_client_hello_authenticates_and_recovers_timestamp() {
        let secret = [0x42u8; 16];
        let ts = 1_750_000_123u32;
        let hello = build_faketls_client_hello(&secret, "www.cloudflare.com", ts).unwrap();
        assert_eq!(hello[0], 0x16);
        assert_eq!(verify_faketls_client_hello(&secret, &hello), Some(ts));
        assert_eq!(verify_faketls_client_hello(&[0x99u8; 16], &hello), None);

        let mut tampered = hello.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert_eq!(verify_faketls_client_hello(&secret, &tampered), None);
        assert_eq!(verify_faketls_client_hello(&secret, &[0x16; 10]), None);
        assert_eq!(verify_faketls_client_hello(&secret, &[0x17; 64]), None);
        assert!(build_faketls_client_hello(&secret, "", ts).is_err());
        assert!(build_faketls_client_hello(&secret, &"a".repeat(254), ts).is_err());
    }
}

//! Pure-Rust `dnstt`-compatible DNS tunnel wire codec & link parser.
//!
//! Encodes encrypted tunnel frames into RFC 1035 DNS query names (unpadded
//! Base32 split across <= 63-byte labels under a tunnel domain, with EDNS0
//! OPT records for 1232–4096 B UDP payloads) and extracts multi-chunk TXT
//! response payloads cleanly. Designed for zero-dependency blackout survival
//! alongside `zero-masterdns`.

/// Maximum bytes in a single DNS label (RFC 1035).
pub const MAX_DNS_LABEL: usize = 63;
/// Maximum wire length of a complete QNAME (RFC 1035).
pub const MAX_DNS_NAME: usize = 253;

/// Parsed `dnstt://` bridge specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsttConfig {
    /// Authoritative tunnel domain (e.g. `t.example.org`).
    pub domain: String,
    /// 32-byte Curve25519 server public key.
    pub pubkey: [u8; 32],
    /// Resolver transport: `udp://ip:53`, `doh://https://...`, or `dot://ip:853`.
    pub resolver: String,
}

impl DnsttConfig {
    /// Parse `dnstt://<64-hex-pubkey>@<domain>?resolver=<url>#<remark>`.
    pub fn parse_link(link: &str) -> Result<Self, String> {
        let rest = link
            .trim()
            .strip_prefix("dnstt://")
            .or_else(|| link.trim().strip_prefix("DNSTT://"))
            .ok_or_else(|| "not a dnstt:// link".to_string())?;
        let without_frag = rest.split('#').next().unwrap_or(rest);
        let (authority, query) = match without_frag.split_once('?') {
            Some((a, q)) => (a, q),
            None => (without_frag, ""),
        };
        let (pub_hex, domain) = authority
            .split_once('@')
            .ok_or_else(|| "dnstt link must be dnstt://<pubkey_hex>@<domain>".to_string())?;
        let raw_key = hex::decode(pub_hex.trim())
            .map_err(|e| format!("dnstt pubkey hex invalid: {e}"))?;
        let pubkey: [u8; 32] = raw_key
            .try_into()
            .map_err(|_| "dnstt pubkey must be exactly 32 bytes (64 hex chars)".to_string())?;
        let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() || !domain.contains('.') {
            return Err("dnstt domain must be a valid FQDN".into());
        }
        let mut resolver = "udp://1.1.1.1:53".to_string();
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "resolver" || k == "doh" || k == "dot" || k == "udp" {
                    let val = v.trim();
                    if !val.is_empty() {
                        resolver = if val.contains("://") {
                            val.to_string()
                        } else {
                            format!("{k}://{val}")
                        };
                    }
                }
            }
        }
        Ok(Self {
            domain,
            pubkey,
            resolver,
        })
    }
}

/// Encode `payload` as lowercase unpadded RFC 4648 Base32 split into <= 63-byte
/// DNS labels followed by `domain` labels.
pub fn encode_qname(payload: &[u8], domain: &str) -> Result<Vec<u8>, String> {
    let b32 = base32_encode(payload);
    let mut labels: Vec<&[u8]> = Vec::new();
    for chunk in b32.as_bytes().chunks(MAX_DNS_LABEL) {
        labels.push(chunk);
    }
    for part in domain.trim().trim_end_matches('.').split('.') {
        if part.is_empty() || part.len() > MAX_DNS_LABEL {
            return Err(format!("invalid DNS domain label '{part}'"));
        }
        labels.push(part.as_bytes());
    }

    let wire_len: usize = labels.iter().map(|l| 1 + l.len()).sum::<usize>() + 1;
    if wire_len > MAX_DNS_NAME + 2 {
        return Err(format!(
            "encoded dnstt QNAME length {wire_len} exceeds DNS maximum"
        ));
    }
    let mut wire = Vec::with_capacity(wire_len);
    for label in labels {
        wire.push(label.len() as u8);
        wire.extend_from_slice(label);
    }
    wire.push(0);
    Ok(wire)
}

/// Decode a Base32-encoded DNS wire QNAME (stripping the trailing `domain`).
pub fn decode_qname(wire_qname: &[u8], domain: &str) -> Result<Vec<u8>, String> {
    let mut labels = Vec::new();
    let mut i = 0usize;
    while i < wire_qname.len() {
        let len = wire_qname[i] as usize;
        i += 1;
        if len == 0 {
            break;
        }
        if i + len > wire_qname.len() {
            return Err("truncated DNS label in QNAME".into());
        }
        labels.push(&wire_qname[i..i + len]);
        i += len;
    }
    let domain_labels: Vec<&str> = domain
        .trim()
        .trim_end_matches('.')
        .split('.')
        .filter(|s| !s.is_empty())
        .collect();
    if labels.len() < domain_labels.len() {
        return Err("QNAME shorter than tunnel domain".into());
    }
    let split = labels.len() - domain_labels.len();
    for (got, expected) in labels[split..].iter().zip(domain_labels.iter()) {
        if !got.eq_ignore_ascii_case(expected.as_bytes()) {
            return Err("QNAME suffix does not match tunnel domain".into());
        }
    }
    let mut joined = String::new();
    for label in &labels[..split] {
        let s = std::str::from_utf8(label).map_err(|_| "non-UTF8 DNS label".to_string())?;
        joined.push_str(s);
    }
    base32_decode(&joined)
}

/// Build a complete RFC 1035 + EDNS0 TXT query packet carrying `payload` under `domain`.
pub fn build_txt_query(tx_id: u16, payload: &[u8], domain: &str) -> Result<Vec<u8>, String> {
    let qname = encode_qname(payload, domain)?;
    let mut pkt = Vec::with_capacity(12 + qname.len() + 4 + 11);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // RD=1 standard query
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT=1 (EDNS0 OPT)
    pkt.extend_from_slice(&qname);
    pkt.extend_from_slice(&16u16.to_be_bytes()); // QTYPE=TXT
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    // EDNS0 OPT record advertising 1232-byte UDP payload (IPv6-safe MTU).
    pkt.push(0x00);
    pkt.extend_from_slice(&41u16.to_be_bytes()); // OPT
    pkt.extend_from_slice(&1232u16.to_be_bytes());
    pkt.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    Ok(pkt)
}

/// Extract concatenated TXT RDATA bytes from all TXT answers in a DNS response.
pub fn extract_txt_answers(response: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if response.len() < 12 {
        return Err("DNS response shorter than 12-byte header".into());
    }
    let qd = u16::from_be_bytes([response[4], response[5]]) as usize;
    let an = u16::from_be_bytes([response[6], response[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qd {
        pos = skip_name(response, pos)?;
        if pos + 4 > response.len() {
            return Err("truncated DNS question".into());
        }
        pos += 4;
    }
    let mut records = Vec::new();
    for _ in 0..an {
        pos = skip_name(response, pos)?;
        if pos + 10 > response.len() {
            return Err("truncated DNS answer header".into());
        }
        let rtype = u16::from_be_bytes([response[pos], response[pos + 1]]);
        let rdlen = u16::from_be_bytes([response[pos + 8], response[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > response.len() {
            return Err("truncated DNS RDATA".into());
        }
        let rdata = &response[pos..pos + rdlen];
        pos += rdlen;
        if rtype == 16 {
            // TXT RDATA: sequence of <len: u8><bytes> character-strings.
            let mut joined = Vec::with_capacity(rdlen);
            let mut r = 0usize;
            while r < rdata.len() {
                let n = rdata[r] as usize;
                r += 1;
                if r + n > rdata.len() {
                    return Err("truncated TXT character-string".into());
                }
                joined.extend_from_slice(&rdata[r..r + n]);
                r += n;
            }
            records.push(joined);
        }
    }
    Ok(records)
}

/// Build a valid DNS TXT response packet (used for testing and server replies).
pub fn build_txt_response(tx_id: u16, qname_wire: &[u8], txt_payload: &[u8]) -> Vec<u8> {
    let mut rdata = Vec::with_capacity(txt_payload.len() + txt_payload.len() / 255 + 2);
    if txt_payload.is_empty() {
        rdata.push(0);
    } else {
        for chunk in txt_payload.chunks(255) {
            rdata.push(chunk.len() as u8);
            rdata.extend_from_slice(chunk);
        }
    }
    let mut pkt = Vec::with_capacity(12 + qname_wire.len() + 4 + 12 + rdata.len());
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&[0x81, 0x80]); // QR=1, RD=1, RA=1, NOERROR
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(qname_wire);
    pkt.extend_from_slice(&16u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    // Answer using compression pointer 0xC00C to question QNAME.
    pkt.extend_from_slice(&[0xC0, 0x0C]);
    pkt.extend_from_slice(&16u16.to_be_bytes()); // TXT
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
    pkt.extend_from_slice(&0u32.to_be_bytes()); // TTL=0
    pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&rdata);
    pkt
}

fn skip_name(packet: &[u8], mut pos: usize) -> Result<usize, String> {
    let mut jumps = 0usize;
    while pos < packet.len() {
        let len = packet[pos];
        if len == 0 {
            return Ok(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            if pos + 2 > packet.len() {
                return Err("truncated DNS compression pointer".into());
            }
            return Ok(pos + 2);
        }
        pos += 1 + len as usize;
        jumps += 1;
        if jumps > 128 {
            return Err("DNS name loop".into());
        }
    }
    Err("unterminated DNS name".into())
}

const B32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

pub fn base32_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 8).div_ceil(5));
    let mut bits: u32 = 0;
    let mut count: u8 = 0;
    for &b in input {
        bits = (bits << 8) | u32::from(b);
        count += 8;
        while count >= 5 {
            count -= 5;
            out.push(B32_ALPHABET[((bits >> count) & 0x1f) as usize] as char);
        }
    }
    if count > 0 {
        out.push(B32_ALPHABET[((bits << (5 - count)) & 0x1f) as usize] as char);
    }
    out
}

pub fn base32_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(input.len() * 5 / 8);
    let mut bits: u32 = 0;
    let mut count: u8 = 0;
    for ch in input.bytes() {
        if ch == b'=' {
            continue;
        }
        let val = match ch.to_ascii_lowercase() {
            b'a'..=b'z' => ch.to_ascii_lowercase() - b'a',
            b'2'..=b'7' => 26 + (ch - b'2'),
            _ => return Err(format!("invalid base32 char '{}'", ch as char)),
        };
        bits = (bits << 5) | u32::from(val);
        count += 5;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dnstt_qname_and_txt_response_round_trip() {
        let payload: Vec<u8> = (0..96u8).collect();
        let qname = encode_qname(&payload, "t.zeronet.example").unwrap();
        let decoded = decode_qname(&qname, "t.zeronet.example").unwrap();
        assert_eq!(decoded, payload);

        let query = build_txt_query(0x4242, &payload, "t.zeronet.example").unwrap();
        assert_eq!(&query[0..2], &[0x42, 0x42]);
        assert_eq!(&query[query.len() - 10..query.len() - 8], &41u16.to_be_bytes());
        assert_eq!(&query[query.len() - 8..query.len() - 6], &1232u16.to_be_bytes());

        let large_reply: Vec<u8> = (0..340u16).map(|i| (i % 251) as u8).collect();
        let resp = build_txt_response(0x4242, &qname, &large_reply);
        let answers = extract_txt_answers(&resp).unwrap();
        assert_eq!(answers.len(), 1);
        assert_eq!(answers[0], large_reply);
    }

    #[test]
    fn parses_dnstt_share_link() {
        let pub_hex = "ab".repeat(32);
        let uri = format!("dnstt://{pub_hex}@t.tunnel.example?resolver=dot://1.1.1.1:853#Blackout");
        let cfg = DnsttConfig::parse_link(&uri).unwrap();
        assert_eq!(cfg.domain, "t.tunnel.example");
        assert_eq!(cfg.pubkey, [0xab; 32]);
        assert_eq!(cfg.resolver, "dot://1.1.1.1:853");

        let upper = format!("DNSTT://{pub_hex}@T.Tunnel.Example.?doh=https://dns.example/dns-query");
        let cfg2 = DnsttConfig::parse_link(&upper).unwrap();
        assert_eq!(cfg2.domain, "t.tunnel.example");
        assert_eq!(cfg2.resolver, "https://dns.example/dns-query");

        let bare = format!("dnstt://{pub_hex}@t.tunnel.example?udp=8.8.8.8:53");
        assert_eq!(DnsttConfig::parse_link(&bare).unwrap().resolver, "udp://8.8.8.8:53");
    }

    #[test]
    fn rejects_invalid_dnstt_links() {
        let pub_hex = "ab".repeat(32);
        assert!(DnsttConfig::parse_link("https://example.com").is_err());
        assert!(DnsttConfig::parse_link("dnstt://no-at-sign.example").is_err());
        assert!(DnsttConfig::parse_link("dnstt://zzzz@t.example").is_err());
        assert!(DnsttConfig::parse_link("dnstt://abcd@t.example").is_err());
        assert!(DnsttConfig::parse_link(&format!("dnstt://{pub_hex}@localhost")).is_err());
    }

    #[test]
    fn qname_and_txt_edge_cases() {
        let empty = encode_qname(&[], "t.example.org").unwrap();
        assert_eq!(decode_qname(&empty, "t.example.org").unwrap(), Vec::<u8>::new());
        assert!(decode_qname(&empty, "other.example.org").is_err());
        assert!(decode_qname(&[1, b't', 0], "t.example.org").is_err());
        assert!(decode_qname(&[5, b'a', b'b'], "t.example.org").is_err());

        assert!(encode_qname(&[], "t..example.org").is_err());
        assert!(encode_qname(&[0u8; 200], "t.example.org").is_err());

        let empty_resp = build_txt_response(1, &empty, &[]);
        assert_eq!(extract_txt_answers(&empty_resp).unwrap(), vec![Vec::<u8>::new()]);
        assert!(extract_txt_answers(&[0u8; 8]).is_err());

        // Truncated TXT character string.
        let mut bad_resp = build_txt_response(1, &empty, b"hi");
        let last = bad_resp.len() - 1;
        bad_resp[last - 2] = 10;
        assert!(extract_txt_answers(&bad_resp).is_err());

        // Case-insensitive domain match.
        let payload = b"hello-dns";
        let q = encode_qname(payload, "T.EXAMPLE.ORG").unwrap();
        assert_eq!(decode_qname(&q, "t.example.org").unwrap(), payload);
    }

    #[test]
    fn base32_handles_uppercase_padding_and_invalid_chars() {
        assert_eq!(base32_encode(b""), "");
        assert_eq!(base32_encode(b"f"), "my");
        assert_eq!(base32_encode(b"foobar"), "mzxw6ytboi");
        assert_eq!(base32_decode("MZXW6YTBOI======").unwrap(), b"foobar");
        assert!(base32_decode("abc1!").is_err());
    }

    #[test]
    fn skips_non_txt_answer_records() {
        let qname = encode_qname(b"ok", "t.example.org").unwrap();
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&0x1234u16.to_be_bytes());
        pkt.extend_from_slice(&[0x81, 0x80]);
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        pkt.extend_from_slice(&2u16.to_be_bytes()); // ANCOUNT=2 (A + TXT)
        pkt.extend_from_slice(&0u32.to_be_bytes());
        pkt.extend_from_slice(&qname);
        pkt.extend_from_slice(&16u16.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes());
        // Record 1: A record
        pkt.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        // Record 2: TXT record "abc"
        pkt.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x10, 0x00, 0x01, 0, 0, 0, 0, 0, 4, 3, b'a', b'b', b'c']);
        let answers = extract_txt_answers(&pkt).unwrap();
        assert_eq!(answers, vec![b"abc".to_vec()]);
    }
}

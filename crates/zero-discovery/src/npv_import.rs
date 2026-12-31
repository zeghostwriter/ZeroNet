//! Multi-engine link batch router with explicit `.npvt` / `.npvs` lock rejection.
//!
//! Accepts raw multi-line text, base64 subscription blobs, or `data:` URIs,
//! routes each supported link or config block to its target ZeroNet engine ID,
//! and rejects encrypted/locked NapsternetV `.npvt` / `.npvs` payloads with a
//! clear user-facing error message.

use std::collections::{BTreeMap, HashSet};

use base64::Engine as _;
use serde::{Deserialize, Serialize};

/// One routed import item ready to hand to the matching ZeroNet engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutedImportItem {
    pub engine: String,
    pub scheme: String,
    pub raw: String,
    pub is_obfuscated_wg: bool,
}

/// Result of routing a multi-link import payload across ZeroNet engines.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutedImportBatch {
    pub items: Vec<RoutedImportItem>,
    pub skipped: Vec<String>,
}

impl RoutedImportBatch {
    pub fn by_engine(&self, engine: &str) -> Vec<&RoutedImportItem> {
        self.items.iter().filter(|item| item.engine == engine).collect()
    }

    pub fn engine_counts(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for item in &self.items {
            *counts.entry(item.engine.clone()).or_insert(0) += 1;
        }
        counts
    }
}

const LOCKED_NPV_ERROR: &str = "Locked NapsternetV (.npvt/.npvs) configs are encrypted and cannot be imported. Export or request standard share links (vless://, vmess://, trojan://, ss://, hysteria2://, wg://, etc.).";

/// Route a single share link to its target ZeroNet engine ID.
pub fn route_single_link(raw: &str) -> Result<RoutedImportItem, String> {
    let trimmed = raw.trim();
    if looks_locked_npv(trimmed) {
        return Err(LOCKED_NPV_ERROR.to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    let (scheme, engine, is_obfuscated_wg) = if lower.starts_with("vless://") {
        ("vless", "zray", false)
    } else if lower.starts_with("vmess://") {
        ("vmess", "zray", false)
    } else if lower.starts_with("trojan://") {
        ("trojan", "zray", false)
    } else if lower.starts_with("ss://") {
        ("ss", "outline", false)
    } else if lower.starts_with("ssconf://") {
        ("ssconf", "outline", false)
    } else if lower.starts_with("hysteria2://") {
        ("hysteria2", "quic", false)
    } else if lower.starts_with("hy2://") {
        ("hy2", "quic", false)
    } else if lower.starts_with("tuic://") {
        ("tuic", "quic", false)
    } else if lower.starts_with("juicity://") {
        ("juicity", "quic", false)
    } else if lower.starts_with("amnezia://") {
        ("amnezia", "amnezia", true)
    } else if lower.starts_with("vpn://") {
        ("vpn", "amnezia", true)
    } else if lower.starts_with("wireguard://") || lower.starts_with("wg://") {
        let obf = has_amnezia_wg_params(&lower);
        let scheme = if lower.starts_with("wireguard://") { "wireguard" } else { "wg" };
        (scheme, if obf { "amnezia" } else { "wireguard" }, obf)
    } else if lower.starts_with("naive+https://") || lower.starts_with("naive://") {
        let scheme = if lower.starts_with("naive+https://") {
            "naive+https"
        } else {
            "naive"
        };
        (scheme, "naive", false)
    } else if lower.starts_with("tg://proxy")
        || lower.starts_with("https://t.me/proxy")
        || lower.starts_with("http://t.me/proxy")
    {
        ("tg://proxy", "mtproto", false)
    } else if lower.starts_with("dnstt://") {
        ("dnstt", "dnstt", false)
    } else if lower.starts_with("sstp://") {
        ("sstp", "sstp", false)
    } else if lower.starts_with("ovpn://") || lower.starts_with("openvpn://") {
        let scheme = if lower.starts_with("openvpn://") { "openvpn" } else { "ovpn" };
        (scheme, "openvpn", false)
    } else {
        return Err(format!("unsupported import link scheme: '{trimmed}'"));
    };

    Ok(RoutedImportItem {
        engine: engine.to_string(),
        scheme: scheme.to_string(),
        raw: trimmed.to_string(),
        is_obfuscated_wg,
    })
}

/// Decode raw/base64/`data:`-URI input and route all entries into a [`RoutedImportBatch`].
pub fn route_import_batch(input: &str) -> Result<RoutedImportBatch, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(RoutedImportBatch::default());
    }
    if looks_locked_npv(trimmed) {
        return Err(LOCKED_NPV_ERROR.to_string());
    }

    let expanded = unwrap_data_or_base64(trimmed)?;
    if looks_locked_npv(&expanded) {
        return Err(LOCKED_NPV_ERROR.to_string());
    }

    let mut batch = RoutedImportBatch::default();
    let mut seen = HashSet::new();

    // Whole-document OpenVPN profile detection.
    let exp_lower = expanded.to_ascii_lowercase();
    if exp_lower.contains("\nremote ")
        || exp_lower.starts_with("remote ")
        || exp_lower.contains("<ca>")
    {
        if exp_lower.contains("dev tun") || exp_lower.contains("client") || exp_lower.contains("<ca>")
        {
            batch.items.push(RoutedImportItem {
                engine: "openvpn".to_string(),
                scheme: "ovpn".to_string(),
                raw: expanded.trim().to_string(),
                is_obfuscated_wg: false,
            });
            return Ok(batch);
        }
    }

    // Whole-document WireGuard / AmneziaWG INI config detection.
    if exp_lower.contains("[interface]") && exp_lower.contains("[peer]") {
        let obf = has_amnezia_wg_params(&exp_lower);
        batch.items.push(RoutedImportItem {
            engine: if obf { "amnezia" } else { "wireguard" }.to_string(),
            scheme: "wg".to_string(),
            raw: expanded.trim().to_string(),
            is_obfuscated_wg: obf,
        });
        return Ok(batch);
    }

    for raw_line in expanded.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if looks_locked_npv(line) {
            return Err(LOCKED_NPV_ERROR.to_string());
        }
        match route_single_link(line) {
            Ok(item) => {
                let dedup = item.raw.split('#').next().unwrap_or(&item.raw).to_string();
                if seen.insert(dedup) {
                    batch.items.push(item);
                }
            }
            Err(_) => batch.skipped.push(line.to_string()),
        }
    }
    Ok(batch)
}

fn has_amnezia_wg_params(lower: &str) -> bool {
    ["jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4"]
        .iter()
        .any(|k| {
            lower.contains(&format!("{k}="))
                || lower.contains(&format!("{k} ="))
                || lower.contains(&format!("&{k}="))
                || lower.contains(&format!("?{k}="))
        })
}

fn looks_locked_npv(text: &str) -> bool {
    let lower = text.trim().to_ascii_lowercase();
    if lower.starts_with("npvt://")
        || lower.starts_with("npvs://")
        || lower.starts_with("npvt")
        || lower.starts_with("npvs")
        || lower.ends_with(".npvt")
        || lower.ends_with(".npvs")
    {
        return true;
    }
    if lower.contains("napsternetv") && lower.contains("locked") {
        return true;
    }
    if (lower.contains(".npvt") || lower.contains(".npvs"))
        && (lower.contains("locked") || lower.contains("encrypted") || lower.contains("npvt_"))
    {
        return true;
    }
    false
}

fn unwrap_data_or_base64(input: &str) -> Result<String, String> {
    if let Some(rest) = input.strip_prefix("data:").or_else(|| input.strip_prefix("DATA:")) {
        let (meta, body) = rest
            .split_once(',')
            .ok_or_else(|| "malformed data: URI in import payload".to_string())?;
        if meta.to_ascii_lowercase().contains(";base64") {
            let bytes = decode_b64_flexible(body.trim())?;
            if bytes.starts_with(b"NPVT") || bytes.starts_with(b"NPVS") {
                return Err(LOCKED_NPV_ERROR.to_string());
            }
            return String::from_utf8(bytes)
                .map_err(|_| "base64 data: URI payload is not valid UTF-8".to_string());
        }
        return Ok(percent_encoding::percent_decode_str(body)
            .decode_utf8_lossy()
            .into_owned());
    }

    // Only attempt bare base64 decode when there is no scheme marker and no whitespace-separated prose.
    if !input.contains("://") && !input.contains("[Interface]") && !input.contains("[interface]") {
        let compact: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if compact.len() >= 16
            && compact
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'='))
        {
            if let Ok(bytes) = decode_b64_flexible(&compact) {
                if bytes.starts_with(b"NPVT") || bytes.starts_with(b"NPVS") {
                    return Err(LOCKED_NPV_ERROR.to_string());
                }
                if let Ok(decoded) = String::from_utf8(bytes) {
                    if decoded.contains("://")
                        || decoded.to_ascii_lowercase().contains("[interface]")
                        || decoded.to_ascii_lowercase().contains("remote ")
                    {
                        return Ok(decoded);
                    }
                }
            }
        }
    }

    Ok(input.to_string())
}

fn decode_b64_flexible(s: &str) -> Result<Vec<u8>, String> {
    let trimmed = s.trim_end_matches('=');
    base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed))
        .map_err(|e| format!("invalid base64 import payload: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_all_supported_engines_and_dedups() {
        let input = "\
vless://uuid@example.com:443#one
vless://uuid@example.com:443#dup
vmess://abc
trojan://pw@example.com:443
ss://YWVzLTI1Ni1nY206cHc=@1.2.3.4:8388
ssconf://example.com/key
hysteria2://pw@example.com:443
hy2://pw@example.com:443
tuic://u:p@example.com:443
juicity://u:p@example.com:443
wireguard://priv@1.2.3.4:51820?publickey=abc
wg://priv@1.2.3.4:51820?jc=4&jmin=20
vpn://amnezia-blob
naive+https://u:p@example.com:443
tg://proxy?server=1.2.3.4&port=443&secret=00112233445566778899aabbccddeeff
dnstt://aa@t.example.org
sstp://vpn.example.org:443
ovpn://vpn.example.org:1194
not-a-link
";
        let batch = route_import_batch(input).unwrap();
        assert_eq!(batch.by_engine("zray").len(), 3);
        assert_eq!(batch.by_engine("outline").len(), 2);
        assert_eq!(batch.by_engine("quic").len(), 4);
        assert_eq!(batch.by_engine("wireguard").len(), 1);
        assert_eq!(batch.by_engine("amnezia").len(), 2);
        assert_eq!(batch.by_engine("naive").len(), 1);
        assert_eq!(batch.by_engine("mtproto").len(), 1);
        assert_eq!(batch.by_engine("dnstt").len(), 1);
        assert_eq!(batch.by_engine("sstp").len(), 1);
        assert_eq!(batch.by_engine("openvpn").len(), 1);
        assert_eq!(batch.skipped, vec!["not-a-link"]);
    }

    #[test]
    fn decodes_base64_and_data_uris_and_raw_configs() {
        let links = "vless://a@b:443\nss://c@d:8388\n";
        let b64 = base64::engine::general_purpose::STANDARD.encode(links);
        assert_eq!(route_import_batch(&b64).unwrap().items.len(), 2);

        let data_uri = format!("data:text/plain;base64,{b64}");
        assert_eq!(route_import_batch(&data_uri).unwrap().items.len(), 2);

        let awg = "[Interface]\nPrivateKey = x\nJc = 4\n[Peer]\nEndpoint = 1.2.3.4:51820\n";
        let awg_batch = route_import_batch(awg).unwrap();
        assert_eq!(awg_batch.items[0].engine, "amnezia");
        assert!(awg_batch.items[0].is_obfuscated_wg);

        let ovpn = "client\ndev tun\nremote 1.2.3.4 443\n<ca>\nPEM\n</ca>\n";
        assert_eq!(route_import_batch(ovpn).unwrap().items[0].engine, "openvpn");
    }

    #[test]
    fn rejects_locked_npvt_and_npvs_payloads() {
        assert!(route_import_batch("npvt://locked-blob").unwrap_err().contains(".npvt/.npvs"));
        assert!(route_import_batch("npvs://locked-blob").is_err());
        assert!(route_import_batch("config.npvt").is_err());
        let npvt_b64 = base64::engine::general_purpose::STANDARD.encode(b"NPVT\x00\x01encrypted");
        assert!(route_import_batch(&npvt_b64).is_err());
        assert!(route_import_batch(&format!("data:application/octet-stream;base64,{npvt_b64}")).is_err());
    }
}

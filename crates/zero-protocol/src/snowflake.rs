//! Tor Snowflake bridge-line parser, default ICE STUN pool, and broker JSON codecs.
//!
//! Pure data/codec layer for Snowflake pluggable transport rendezvous: parses
//! `snowflake <addr> <fp> url=<...> front=<...> fronts=<...> ice=<...> utls-imitate=<...>`
//! lines, ships a wide public STUN fallback list, and encodes/decodes broker
//! client poll JSON payloads using `crate::json` (no extra dependencies).

use crate::json::JsonValue;

/// Wide default pool of public ICE STUN servers for Snowflake WebRTC NAT traversal.
pub const DEFAULT_ICE_SERVERS: &[&str] = &[
    "stun:stun.l.google.com:19302",
    "stun:stun1.l.google.com:19302",
    "stun:stun2.l.google.com:19302",
    "stun:stun3.l.google.com:19302",
    "stun:stun4.l.google.com:19302",
    "stun:stun.cloudflare.com:3478",
    "stun:stun.voip.blackberry.com:3478",
    "stun:stun.antisip.com:3478",
    "stun:stun.epygi.com:3478",
    "stun:stun.uls.co.za:3478",
    "stun:stun.stunprotocol.org:3478",
    "stun:stun.sonetel.com:3478",
    "stun:stun.sonetel.net:3478",
    "stun:stun.ekiga.net:3478",
    "stun:stun.ideasip.com:3478",
    "stun:stun.schlund.de:3478",
    "stun:stun.nextcloud.com:3478",
    "stun:stun.sipgate.net:3478",
    "stun:stun.miwifi.com:3478",
    "stun:stun.qq.com:3478",
];

/// Parsed Tor Snowflake bridge line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnowflakeBridge {
    pub addr: String,
    pub fingerprint: String,
    pub url: Option<String>,
    pub front: Option<String>,
    pub fronts: Vec<String>,
    pub ice: Vec<String>,
    pub utls_imitate: Option<String>,
    pub extras: Vec<(String, String)>,
}

impl SnowflakeBridge {
    /// Parse a Tor Snowflake bridge line (with optional leading `Bridge `).
    pub fn parse_bridge_line(line: &str) -> Result<Self, String> {
        let tokens = split_bridge_tokens(line.trim())?;
        let mut idx = 0usize;
        if tokens
            .first()
            .is_some_and(|t| t.eq_ignore_ascii_case("bridge"))
        {
            idx += 1;
        }
        let transport = tokens
            .get(idx)
            .ok_or_else(|| "empty Snowflake bridge line".to_string())?;
        if !transport.eq_ignore_ascii_case("snowflake") {
            return Err(format!("expected 'snowflake' transport, got '{transport}'"));
        }
        let addr = tokens
            .get(idx + 1)
            .cloned()
            .ok_or_else(|| "Snowflake bridge line missing address".to_string())?;
        let fp_raw = tokens
            .get(idx + 2)
            .ok_or_else(|| "Snowflake bridge line missing fingerprint".to_string())?;
        if fp_raw.len() != 40 || !fp_raw.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "invalid Snowflake fingerprint '{fp_raw}' (expected 40 hex chars)"
            ));
        }

        let mut url = None;
        let mut front = None;
        let mut fronts = Vec::new();
        let mut ice = Vec::new();
        let mut utls_imitate = None;
        let mut extras = Vec::new();

        for token in &tokens[idx + 3..] {
            let (k, v) = token
                .split_once('=')
                .ok_or_else(|| format!("malformed Snowflake parameter '{token}'"))?;
            let value = v.trim();
            match k.to_ascii_lowercase().as_str() {
                "url" => {
                    if !value.is_empty() {
                        url = Some(value.to_string());
                    }
                }
                "front" => {
                    if !value.is_empty() {
                        front = Some(value.to_string());
                    }
                }
                "fronts" => {
                    fronts = split_csv_values(value);
                }
                "ice" => {
                    ice = split_csv_values(value);
                }
                "utls-imitate" => {
                    if !value.is_empty() {
                        utls_imitate = Some(value.to_string());
                    }
                }
                other => {
                    extras.push((other.to_string(), value.to_string()));
                }
            }
        }

        Ok(Self {
            addr,
            fingerprint: fp_raw.to_ascii_uppercase(),
            url,
            front,
            fronts,
            ice,
            utls_imitate,
            extras,
        })
    }

    /// Combined deduplicated domain-fronting hosts (`front` followed by `fronts`).
    pub fn effective_fronts(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(f) = &self.front {
            out.push(f.clone());
        }
        for f in &self.fronts {
            if !out.iter().any(|existing| existing.eq_ignore_ascii_case(f)) {
                out.push(f.clone());
            }
        }
        out
    }

    /// Configured ICE STUN servers, falling back to [`DEFAULT_ICE_SERVERS`] when empty.
    pub fn effective_ice_servers(&self) -> Vec<String> {
        if self.ice.is_empty() {
            DEFAULT_ICE_SERVERS.iter().map(|s| (*s).to_string()).collect()
        } else {
            self.ice.clone()
        }
    }
}

/// JSON request payload sent to a Snowflake broker client-poll endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnowflakeBrokerRequest {
    pub version: String,
    pub offer: String,
    pub nat: Option<String>,
    pub fingerprint: Option<String>,
}

impl SnowflakeBrokerRequest {
    pub fn new(offer: impl Into<String>) -> Self {
        Self {
            version: "1.3".to_string(),
            offer: offer.into(),
            nat: None,
            fingerprint: None,
        }
    }

    pub fn to_json(&self) -> String {
        let mut fields = vec![
            ("Version".to_string(), JsonValue::String(self.version.clone())),
            ("Offer".to_string(), JsonValue::String(self.offer.clone())),
        ];
        if let Some(nat) = &self.nat {
            fields.push(("NAT".to_string(), JsonValue::String(nat.clone())));
        }
        if let Some(fp) = &self.fingerprint {
            fields.push(("Fingerprint".to_string(), JsonValue::String(fp.clone())));
        }
        JsonValue::Object(fields).to_json_string()
    }

    pub fn from_json(raw: &str) -> Result<Self, String> {
        let value = crate::json::parse(raw)?;
        let version = value
            .get_any(&["Version", "version"])
            .and_then(JsonValue::as_str)
            .unwrap_or("1.3")
            .to_string();
        let offer = value
            .get_any(&["Offer", "offer"])
            .and_then(JsonValue::as_str)
            .ok_or_else(|| "Snowflake broker request missing 'Offer'".to_string())?
            .to_string();
        let nat = value
            .get_any(&["NAT", "nat"])
            .and_then(JsonValue::as_str)
            .map(str::to_string);
        let fingerprint = value
            .get_any(&["Fingerprint", "fingerprint"])
            .and_then(JsonValue::as_str)
            .map(str::to_string);
        Ok(Self {
            version,
            offer,
            nat,
            fingerprint,
        })
    }
}

/// JSON response payload returned by a Snowflake broker client-poll endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnowflakeBrokerResponse {
    pub answer: Option<String>,
    pub error: Option<String>,
}

impl SnowflakeBrokerResponse {
    pub fn to_json(&self) -> String {
        let mut fields = Vec::new();
        if let Some(answer) = &self.answer {
            fields.push(("Answer".to_string(), JsonValue::String(answer.clone())));
        }
        if let Some(error) = &self.error {
            fields.push(("Error".to_string(), JsonValue::String(error.clone())));
        }
        JsonValue::Object(fields).to_json_string()
    }

    pub fn from_json(raw: &str) -> Result<Self, String> {
        let value = crate::json::parse(raw)?;
        let answer = value
            .get_any(&["Answer", "answer"])
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let error = value
            .get_any(&["Error", "error"])
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        Ok(Self { answer, error })
    }

    pub fn into_answer(self) -> Result<String, String> {
        if let Some(err) = self.error {
            return Err(format!("Snowflake broker error: {err}"));
        }
        self.answer
            .ok_or_else(|| "Snowflake broker response missing 'Answer'".to_string())
    }
}

fn split_csv_values(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn split_bridge_tokens(line: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    let mut has_token = false;

    for ch in line.chars() {
        match ch {
            '"' => {
                in_quote = !in_quote;
                has_token = true;
            }
            c if c.is_ascii_whitespace() && !in_quote => {
                if has_token {
                    tokens.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            c => {
                cur.push(c);
                has_token = true;
            }
        }
    }
    if in_quote {
        return Err("unterminated quote in Snowflake bridge line".into());
    }
    if has_token {
        tokens.push(cur);
    }
    Ok(tokens)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_snowflake_bridge_line() {
        let fp = "2b280b23e1107bb62abfc40ddcc8824814f80a72";
        let line = format!(
            "Bridge snowflake 192.0.2.3:80 {fp} \
             url=https://snowflake-broker.torproject.net.global.prod.fastly.net/ \
             front=cdn.sstatic.net \
             fronts=cdn.sstatic.net,www.shazam.com \
             ice=stun:stun.l.google.com:19302,stun:stun.cloudflare.com:3478 \
             utls-imitate=hellorandomizedalpn \
             ampcache=https://cdn.ampproject.org/"
        );
        let bridge = SnowflakeBridge::parse_bridge_line(&line).unwrap();
        assert_eq!(bridge.addr, "192.0.2.3:80");
        assert_eq!(bridge.fingerprint, fp.to_ascii_uppercase());
        assert_eq!(
            bridge.url.as_deref(),
            Some("https://snowflake-broker.torproject.net.global.prod.fastly.net/")
        );
        assert_eq!(bridge.front.as_deref(), Some("cdn.sstatic.net"));
        assert_eq!(
            bridge.effective_fronts(),
            vec!["cdn.sstatic.net", "www.shazam.com"]
        );
        assert_eq!(bridge.ice.len(), 2);
        assert_eq!(bridge.utls_imitate.as_deref(), Some("hellorandomizedalpn"));
        assert_eq!(
            bridge.extras,
            vec![("ampcache".into(), "https://cdn.ampproject.org/".into())]
        );
    }

    #[test]
    fn default_ice_list_and_validation() {
        let fp = "AA".repeat(20);
        let minimal = SnowflakeBridge::parse_bridge_line(&format!("snowflake 192.0.2.4:1 {fp}")).unwrap();
        assert_eq!(minimal.effective_ice_servers().len(), DEFAULT_ICE_SERVERS.len());
        assert!(DEFAULT_ICE_SERVERS.len() >= 10);
        assert!(DEFAULT_ICE_SERVERS.iter().all(|s| s.starts_with("stun:")));

        assert!(SnowflakeBridge::parse_bridge_line("obfs4 1.2.3.4:443 AAAA").is_err());
        assert!(SnowflakeBridge::parse_bridge_line("snowflake 1.2.3.4:443 SHORT").is_err());
        assert!(SnowflakeBridge::parse_bridge_line(&format!("snowflake 1.2.3.4:443 {fp} badparam")).is_err());
    }

    #[test]
    fn broker_json_round_trip_and_error_handling() {
        let req = SnowflakeBrokerRequest {
            version: "1.3".into(),
            offer: "{\"type\":\"offer\",\"sdp\":\"v=0\\r\\n\"}".into(),
            nat: Some("restricted".into()),
            fingerprint: Some("2B28".into()),
        };
        let encoded = req.to_json();
        let decoded = SnowflakeBrokerRequest::from_json(&encoded).unwrap();
        assert_eq!(decoded, req);

        let resp_ok = SnowflakeBrokerResponse {
            answer: Some("{\"type\":\"answer\",\"sdp\":\"v=0\\r\\n\"}".into()),
            error: None,
        };
        let parsed_ok = SnowflakeBrokerResponse::from_json(&resp_ok.to_json()).unwrap();
        assert!(parsed_ok.into_answer().unwrap().contains("answer"));

        let resp_err = SnowflakeBrokerResponse::from_json("{\"Error\":\"no snowflake proxies\"}").unwrap();
        assert!(resp_err.into_answer().unwrap_err().contains("no snowflake proxies"));
        assert!(SnowflakeBrokerRequest::from_json("{\"Version\":\"1.3\"}").is_err());
    }
}

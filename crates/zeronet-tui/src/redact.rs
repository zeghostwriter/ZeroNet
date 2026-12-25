//! Secrets have one representation in this app: masked, with a length.
//!
//! A profile is mostly secret material. A UUID is a password, a REALITY private
//! key signs the handshake, a Shadowsocks key decrypts the stream. Those values
//! must never reach a log, a diagnostic bundle, an error message or a rendered
//! cell by accident, so they do not travel as `String` at all: [`Secret`] wraps
//! them, and its `Debug` and `Display` both mask. Reading one takes an explicit
//! call to [`Secret::expose`], which makes every use greppable.
//!
//! A user can still read their own secret for three seconds by asking. That is
//! [`Reveal`]: a hold, not a toggle, and it expires on the injected clock.

use std::time::{Duration, Instant};

use crate::tokens::SECRET_REVEAL;

/// Keys whose values are secret in a ZeroNet/Xray-style profile. Matched
/// case-insensitively after `_` and `-` are removed.
const SECRET_KEYS: &[&str] = &[
    "id",
    "uuid",
    "password",
    "pass",
    "privatekey",
    "shortid",
    "spx",
    "psk",
    "presharedkey",
    "obfspassword",
    "auth",
    "token",
    "secret",
    "key",
];

/// Whether a field name holds secret material.
///
/// `key` is deliberately included: in these configs it is a private or shared
/// key, and treating a public key as secret costs a reader nothing while
/// leaking a private one costs everything.
pub fn is_secret_key(key: &str) -> bool {
    let normalised: String = key
        .chars()
        .filter(|c| *c != '_' && *c != '-')
        .flat_map(char::to_lowercase)
        .collect();
    SECRET_KEYS.contains(&normalised.as_str())
}

/// A value that must not be printed. `Debug`, `Display` and serialisation all
/// mask it; [`Secret::expose`] is the only way out.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The real value. Every call site is a decision, and every one is
    /// greppable.
    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.chars().count()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The masked form: dots and a length, never a prefix or suffix. A last
    /// four characters is still four characters an attacker did not have.
    pub fn masked(&self) -> String {
        mask(&self.0)
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.masked())
    }
}

impl std::fmt::Display for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.masked())
    }
}

impl serde::Serialize for Secret {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str("<redacted>")
    }
}

/// The mask used everywhere: eight dots and the character count.
pub fn mask(value: &str) -> String {
    if value.is_empty() {
        return "<empty>".into();
    }
    format!("•••••••• ({} chars)", value.chars().count())
}

/// A hold-to-reveal timer for one field.
#[derive(Debug, Clone, Default)]
pub struct Reveal {
    until: Option<Instant>,
}

impl Reveal {
    pub fn new() -> Self {
        Self::default()
    }

    /// Start or extend the reveal window.
    pub fn hold(&mut self, now: Instant) {
        self.until = Some(now + SECRET_REVEAL);
    }

    /// End it early.
    pub fn hide(&mut self) {
        self.until = None;
    }

    pub fn visible(&self, now: Instant) -> bool {
        matches!(self.until, Some(until) if now < until)
    }

    pub fn remaining(&self, now: Instant) -> Duration {
        match self.until {
            Some(until) if now < until => until.saturating_duration_since(now),
            _ => Duration::ZERO,
        }
    }
}

/// Redact secret values in a JSON document, keeping every other field and the
/// structure intact.
///
/// A document that does not parse is still redacted, by the text scanner, so a
/// malformed profile cannot leak through the error path.
pub fn redact_json(raw: &str) -> String {
    match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(mut value) => {
            walk(&mut value);
            serde_json::to_string(&value).unwrap_or_else(|_| redact_text(raw))
        }
        Err(_) => redact_text(raw),
    }
}

/// Same, pretty-printed for a file a person may open.
pub fn redact_json_pretty(raw: &str) -> String {
    match serde_json::from_str::<serde_json::Value>(raw) {
        Ok(mut value) => {
            walk(&mut value);
            serde_json::to_string_pretty(&value).unwrap_or_else(|_| redact_text(raw))
        }
        Err(_) => redact_text(raw),
    }
}

fn walk(value: &mut serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                if is_secret_key(key) {
                    if let Some(text) = child.as_str() {
                        let masked = mask(text);
                        *child = serde_json::Value::String(masked);
                        continue;
                    }
                }
                walk(child);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                walk(item);
            }
        }
        _ => {}
    }
}

/// Redact `"key": "value"` and `key=value` pairs in free text.
///
/// Used on engine log lines and on documents that failed to parse. It never
/// removes text it does not recognise as a secret value.
pub fn redact_text(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        // A key can only start at the beginning of a token.
        let at_token_start = i == 0 || !is_word(chars[i - 1]);
        if at_token_start && (chars[i].is_alphabetic() || chars[i] == '"') {
            let quoted = chars[i] == '"';
            let key_start = if quoted { i + 1 } else { i };
            let mut key_end = key_start;
            while key_end < chars.len()
                && (chars[key_end].is_alphanumeric()
                    || chars[key_end] == '_'
                    || chars[key_end] == '-')
            {
                key_end += 1;
            }
            let key: String = chars[key_start..key_end].iter().collect();
            let mut after = key_end;
            if quoted && after < chars.len() && chars[after] == '"' {
                after += 1;
            }
            // Optional spaces, then one separator.
            let mut sep = after;
            while sep < chars.len() && chars[sep].is_whitespace() {
                sep += 1;
            }
            let separator = chars.get(sep).copied();
            if is_secret_key(&key) && matches!(separator, Some(':') | Some('=')) {
                // Emit the key and separator as they were.
                out.extend(&chars[i..=sep]);
                let mut value_start = sep + 1;
                while value_start < chars.len() && chars[value_start].is_whitespace() {
                    value_start += 1;
                }
                let value_quoted = chars.get(value_start) == Some(&'"');
                if value_quoted {
                    value_start += 1;
                }
                let mut value_end = value_start;
                while value_end < chars.len() {
                    let ch = chars[value_end];
                    if value_quoted {
                        if ch == '"' || ch == '\n' {
                            break;
                        }
                    } else if ch == ',' || ch == '}' || ch == ']' || ch.is_whitespace() {
                        break;
                    }
                    value_end += 1;
                }
                let value: String = chars[value_start..value_end].iter().collect();
                out.push_str(&mask(&value));
                if value_quoted && value_end < chars.len() && chars[value_end] == '"' {
                    out.push('"');
                    i = value_end + 1;
                } else {
                    i = value_end;
                }
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '-'
}

/// Redact the secret-bearing parts of a share link.
///
/// `vless://uuid@host:port?...`, `ss://base64`, `trojan://password@host` and
/// `vmess://base64json` are all covered. Host, port and non-secret query
/// parameters survive so the link still identifies the profile.
pub fn redact_link(link: &str) -> String {
    let (scheme, rest) = match link.split_once("://") {
        Some(pair) => pair,
        None => return redact_text(link),
    };
    let scheme_lower = scheme.to_ascii_lowercase();
    if scheme_lower == "vmess" || scheme_lower == "ss" {
        // The whole payload is the credential.
        return format!("{scheme}://{}", mask(rest));
    }

    let (authority_and_path, query) = match rest.split_once('?') {
        Some((left, right)) => (left, Some(right)),
        None => (rest, None),
    };
    let authority = match authority_and_path.rsplit_once('@') {
        Some((_, host)) => format!("{}@{}", mask("<credential>"), host),
        None => authority_and_path.to_string(),
    };
    let redacted_query = query.map(|q| {
        q.split('&')
            .map(|pair| match pair.split_once('=') {
                Some((key, value)) if is_secret_key(key) => format!("{key}={}", mask(value)),
                _ => pair.to_string(),
            })
            .collect::<Vec<_>>()
            .join("&")
    });
    match redacted_query {
        Some(query) if !query.is_empty() => format!("{scheme}://{authority}?{query}"),
        _ => format!("{scheme}://{authority}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID_SENTINEL: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";
    const PASSWORD_SENTINEL: &str = "correct-horse-battery-staple";
    const PRIVATE_SENTINEL: &str = "yJ8s3KqLmN0pQrStUvWxYz1234567890abcdef";

    #[test]
    fn a_secret_never_prints_through_debug_display_or_json() {
        let secret = Secret::new(PASSWORD_SENTINEL);
        assert!(!format!("{secret:?}").contains(PASSWORD_SENTINEL));
        assert!(!format!("{secret}").contains(PASSWORD_SENTINEL));
        let json = serde_json::to_string(&secret).unwrap();
        assert_eq!(json, "\"<redacted>\"");
        assert!(!secret.masked().contains(PASSWORD_SENTINEL));
        assert!(secret.masked().contains("chars"));
    }

    #[test]
    fn exposing_is_explicit() {
        let secret = Secret::new("abc");
        assert_eq!(secret.expose(), "abc");
        assert_eq!(secret.len(), 3);
    }

    #[test]
    fn json_secrets_are_masked_and_everything_else_survives() {
        let raw = format!(
            r#"{{"outbounds":[{{"protocol":"vless","settings":{{"vnext":[{{"address":"example.invalid","port":443,"users":[{{"id":"{UUID_SENTINEL}","encryption":"none"}}]}}]}}}}],"password":"{PASSWORD_SENTINEL}"}}"#
        );
        let out = redact_json(&raw);
        assert!(!out.contains(UUID_SENTINEL));
        assert!(!out.contains(PASSWORD_SENTINEL));
        assert!(out.contains("example.invalid"));
        assert!(out.contains("\"port\":443"));
        assert!(out.contains("vless"));
        assert!(out.contains("encryption"));
    }

    #[test]
    fn nested_private_keys_are_masked() {
        let raw = format!(r#"{{"realitySettings":{{"privateKey":"{PRIVATE_SENTINEL}"}}}}"#);
        let out = redact_json(&raw);
        assert!(!out.contains(PRIVATE_SENTINEL));
        assert!(out.contains("privateKey"));
    }

    #[test]
    fn malformed_json_is_still_redacted_by_the_text_scanner() {
        let raw = format!(r#"{{"id": "{UUID_SENTINEL}", "broken": "#);
        let out = redact_json(&raw);
        assert!(!out.contains(UUID_SENTINEL), "leaked: {out}");
        assert!(out.contains("id"));
    }

    #[test]
    fn logs_with_pairs_are_redacted() {
        let line = format!("engine start id={UUID_SENTINEL} password={PASSWORD_SENTINEL} port=443");
        let out = redact_text(&line);
        assert!(!out.contains(UUID_SENTINEL));
        assert!(!out.contains(PASSWORD_SENTINEL));
        assert!(out.contains("port=443"));
    }

    #[test]
    fn a_public_label_is_not_mistaken_for_a_secret() {
        let line = "server=ams-01 latency_ms=42";
        assert_eq!(redact_text(line), line);
    }

    #[test]
    fn a_share_link_keeps_its_host_and_masks_its_credential() {
        let link = format!(
            "vless://{UUID_SENTINEL}@ams.example:443?type=xhttp&psk={PRIVATE_SENTINEL}&sni=ams.example"
        );
        let out = redact_link(&link);
        assert!(!out.contains(UUID_SENTINEL));
        assert!(!out.contains(PRIVATE_SENTINEL));
        assert!(out.contains("ams.example"));
        assert!(out.contains("443"));
        assert!(out.contains("type=xhttp"));
    }

    #[test]
    fn shadowsocks_and_vmess_payloads_are_masked_whole() {
        for scheme in ["ss", "vmess"] {
            let link = format!("{scheme}://{PASSWORD_SENTINEL}");
            let out = redact_link(&link);
            assert!(!out.contains(PASSWORD_SENTINEL));
            assert!(out.starts_with(scheme));
        }
    }

    #[test]
    fn reveal_holds_for_three_seconds_and_then_masks() {
        let now = Instant::now();
        let mut reveal = Reveal::new();
        assert!(!reveal.visible(now));
        reveal.hold(now);
        assert!(reveal.visible(now));
        assert!(reveal.visible(now + SECRET_REVEAL - Duration::from_millis(1)));
        assert!(!reveal.visible(now + SECRET_REVEAL));
        assert_eq!(reveal.remaining(now), SECRET_REVEAL);
    }

    #[test]
    fn hostile_input_does_not_panic() {
        for raw in [
            "",
            "\"",
            "{\"id\":",
            "id=",
            "id",
            "ünïcode=✓",
            "ss://",
            "vless://@",
            "{\"id\": {\"nested\": true}}",
        ] {
            let _ = redact_json(raw);
            let _ = redact_text(raw);
            let _ = redact_link(raw);
        }
    }
}

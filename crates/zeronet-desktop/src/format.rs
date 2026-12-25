//! Small pure helpers: formatting measured numbers, colouring latency,
//! sanitising names for egui's bundled fonts. Kept pure so they carry unit
//! tests and the views stay declarative.

use crate::theme::Tokens;
use eframe::egui::Color32;

/// Bytes per second (or a byte count) as `1.2 MB/s` / `342 KB`.
pub fn human_bytes(bytes: u64, per_second: bool) -> String {
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1000.0 && unit < UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    let text = if unit == 0 {
        format!("{bytes}")
    } else if value >= 100.0 {
        format!("{value:.0}")
    } else if value >= 10.0 {
        format!("{value:.1}")
    } else {
        format!("{value:.2}")
    };
    if per_second {
        format!("{text} {}/s", UNITS[unit])
    } else {
        format!("{text} {}", UNITS[unit])
    }
}

/// Seconds as `01:23` (or `1:02:03` past an hour).
pub fn clock(seconds: u64) -> String {
    if seconds >= 3600 {
        format!(
            "{}:{:02}:{:02}",
            seconds / 3600,
            (seconds % 3600) / 60,
            seconds % 60
        )
    } else {
        format!("{:02}:{:02}", seconds / 60, seconds % 60)
    }
}

/// A latency for display: whole milliseconds, or `not tested` when never
/// measured. A missing measurement is shown as missing, never as 0 ms,
/// and never as a bare dash a reader has to decode.
pub fn latency(ms: Option<f64>) -> String {
    ms.map(|v| format!("{v:.0} ms"))
        .unwrap_or_else(|| "not tested".into())
}

/// Latency colour the family uses everywhere: green when quick, amber when
/// usable, red when slow, muted when unmeasured.
pub fn latency_color(tokens: &Tokens, ms: Option<f64>) -> Color32 {
    match ms {
        None => tokens.muted,
        Some(v) if v < 0.0 => tokens.muted,
        Some(v) if v < 300.0 => tokens.ok,
        Some(v) if v < 800.0 => tokens.warn,
        Some(_) => tokens.err,
    }
}

/// A stable colour for a protocol chip, so `vless` always looks the same
/// wherever it appears. Colours come from the theme roles plus a few
/// harmonious neighbours; the protocol name is always written out too, so
/// colour is never the only carrier of meaning.
pub fn protocol_color(tokens: &Tokens, protocol: &str) -> Color32 {
    match protocol.to_ascii_lowercase().as_str() {
        "vless" => tokens.accent,
        "vmess" => tokens.accent_hot,
        "trojan" => tokens.info,
        "shadowsocks" | "ss" => tokens.ok,
        "wireguard" | "wg" => tokens.warn,
        "hysteria2" | "hysteria" | "tuic" | "juicity" => tokens.accent_bright,
        "reality" => tokens.err,
        _ => tokens.muted,
    }
}

/// A profile name as egui's bundled fonts can draw it. Regional-indicator
/// flag pairs become the two letters they stand for (`🇳🇱` → `NL`); other
/// pictographs are dropped because the bundled font has no glyphs for them
/// and egui would draw tofu boxes. All other scripts pass through.
pub fn display_name(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let regional = ('\u{1F1E6}'..='\u{1F1FF}').contains(&c);
        if regional && i + 1 < chars.len() && ('\u{1F1E6}'..='\u{1F1FF}').contains(&chars[i + 1]) {
            out.push((b'A' + (c as u32 - 0x1F1E6) as u8) as char);
            out.push((b'A' + (chars[i + 1] as u32 - 0x1F1E6) as u8) as char);
            i += 2;
            continue;
        }
        let code = c as u32;
        let pictograph = matches!(
            code,
            0x1F000..=0x1FAFF | 0x2600..=0x27BF | 0xFE0F | 0x200D | 0x2B00..=0x2BFF
        );
        if !pictograph {
            out.push(c);
        }
        i += 1;
    }
    let cleaned = out.split_whitespace().collect::<Vec<_>>().join(" ");
    if cleaned.is_empty() {
        "Unnamed profile".to_string()
    } else {
        cleaned
    }
}

/// True when a string contains Arabic-script letters. egui has no bidi
/// shaper in this build, so such names draw unjoined; the profiles screen
/// warns about that instead of pretending otherwise.
pub fn has_arabic(text: &str) -> bool {
    text.chars()
        .any(|c| matches!(c as u32, 0x0600..=0x06FF | 0xFB50..=0xFDFF | 0xFE70..=0xFEFF))
}

/// Trim to at most `limit` characters, ending with an ellipsis when cut.
pub fn truncate(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit || limit == 0 {
        return text.to_string();
    }
    let mut out: String = text.chars().take(limit.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Whether this process runs as root (Unix). TUN needs real privilege; the
/// UI must not claim TUN is ready when it cannot be. Reads `/proc/self`
/// rather than shelling out, and answers `false` when unsure.
pub fn is_elevated() -> bool {
    #[cfg(unix)]
    {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                // `Uid:\t<real>\t<effective>\t...`
                if let Some(rest) = line.strip_prefix("Uid:") {
                    let mut fields = rest.split_whitespace();
                    let _real = fields.next();
                    return fields.next() == Some("0");
                }
            }
        }
        false
    }
    #[cfg(not(unix))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_format_scales_and_keeps_units() {
        assert_eq!(human_bytes(0, true), "0 B/s");
        assert_eq!(human_bytes(999, false), "999 B");
        assert_eq!(human_bytes(1500, true), "1.50 KB/s");
        assert_eq!(human_bytes(12_340_000, false), "12.3 MB");
        assert_eq!(human_bytes(2_500_000_000, false), "2.50 GB");
    }

    #[test]
    fn clock_is_honest_past_an_hour() {
        assert_eq!(clock(0), "00:00");
        assert_eq!(clock(83), "01:23");
        assert_eq!(clock(3723), "1:02:03");
    }

    #[test]
    fn missing_latency_is_never_zero() {
        assert_eq!(latency(None), "not tested");
        assert_eq!(latency(Some(42.4)), "42 ms");
        let t = Tokens::of("golden-dark");
        assert_eq!(latency_color(&t, None), t.muted);
        assert_eq!(latency_color(&t, Some(10.0)), t.ok);
        assert_eq!(latency_color(&t, Some(500.0)), t.warn);
        assert_eq!(latency_color(&t, Some(5000.0)), t.err);
    }

    #[test]
    fn flags_become_letters_and_text_survives() {
        assert_eq!(display_name("\u{1F1F3}\u{1F1F1} | VLESS"), "NL | VLESS");
        assert_eq!(display_name("  plain  name "), "plain name");
        assert_eq!(display_name(""), "Unnamed profile");
        assert!(has_arabic("سلام"));
        assert!(!has_arabic("hello"));
    }

    #[test]
    fn truncate_respects_the_budget() {
        assert_eq!(truncate("short", 10), "short");
        assert_eq!(truncate("a very long name indeed", 8).chars().count(), 8);
    }
}

//! Subscription & link remark sanitizer, usage/expiry parser, and Jalali date helper.
//!
//! Strips invisible zero-width Unicode characters, HTML tags, and backticks;
//! normalizes Persian/Arabic digits; extracts country codes (emoji flags, ISO
//! tags, and English/Persian names); and parses `Subscription-Userinfo`,
//! `profile-update-interval`, and Persian/English remaining/expiry labels.

use serde::{Deserialize, Serialize};

/// A Jalali (Solar Hijri) calendar date preserved from subscription remarks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct JalaliDate {
    pub year: u16,
    pub month: u8,
    pub day: u8,
}

impl JalaliDate {
    /// Convert a Jalali date to its Gregorian `(year, month, day)` equivalent.
    pub fn to_gregorian(self) -> (u16, u8, u8) {
        let jy = i32::from(self.year) + 1595;
        let jm = i32::from(self.month);
        let jd = i32::from(self.day);
        let mut days = -355_668 + (365 * jy) + ((jy / 33) * 8) + (((jy % 33) + 3) / 4) + jd;
        days += if jm < 7 {
            (jm - 1) * 31
        } else {
            ((jm - 7) * 30) + 186
        };
        let mut gy = 400 * (days / 146_097);
        days %= 146_097;
        if days > 36_524 {
            days -= 1;
            gy += 100 * (days / 36_524);
            days %= 36_524;
            if days >= 365 {
                days += 1;
            }
        }
        gy += 4 * (days / 1_461);
        days %= 1_461;
        if days > 365 {
            gy += (days - 1) / 365;
            days = (days - 1) % 365;
        }
        let mut gd = days + 1;
        let leap = (gy % 4 == 0 && gy % 100 != 0) || (gy % 400 == 0);
        let sal_a = [
            0,
            31,
            if leap { 29 } else { 28 },
            31,
            30,
            31,
            30,
            31,
            31,
            30,
            31,
            30,
            31,
        ];
        let mut gm = 1u8;
        while gm <= 12 && gd > sal_a[usize::from(gm)] {
            gd -= sal_a[usize::from(gm)];
            gm += 1;
        }
        (gy.max(0) as u16, gm, gd.max(1) as u8)
    }
}

/// Parsed usage, remaining quota, expiry, and update-interval metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageInfo {
    pub upload_bytes: Option<u64>,
    pub download_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    pub remaining_bytes: Option<u64>,
    pub expire_unix_secs: Option<u64>,
    pub update_interval_hours: Option<u32>,
    pub jalali_expiry: Option<JalaliDate>,
    pub remaining_days: Option<u32>,
}

/// Cleaned remark summary ready for UI display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanitizedRemark {
    pub display_name: String,
    pub country_code: Option<String>,
    pub usage: UsageInfo,
}

/// Convert Persian (`۰`–`۹`) and Arabic-Indic (`٠`–`٩`) digits to ASCII `0`–`9`.
pub fn normalize_digits(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\u{06F0}'..='\u{06F9}' => out.push((b'0' + (ch as u32 - 0x06F0) as u8) as char),
            '\u{0660}'..='\u{0669}' => out.push((b'0' + (ch as u32 - 0x0660) as u8) as char),
            other => out.push(other),
        }
    }
    out
}

/// Strip zero-width Unicode chars, HTML tags, backticks, and extra whitespace.
pub fn strip_invisible_and_markup(raw: &str) -> String {
    let mut no_tags = String::with_capacity(raw.len());
    let mut in_tag = false;
    for ch in raw.chars() {
        match ch {
            '<' => {
                in_tag = true;
            }
            '>' if in_tag => {
                in_tag = false;
            }
            _ if in_tag => {}
            '`' => {}
            '\u{00AD}' | '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{200E}' | '\u{200F}'
            | '\u{202A}'..='\u{202E}' | '\u{2060}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}' => {}
            c if c.is_control() => no_tags.push(' '),
            c => no_tags.push(c),
        }
    }
    no_tags.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Parse an HTTP `Subscription-Userinfo` header value.
pub fn parse_subscription_userinfo(header: &str) -> UsageInfo {
    let mut info = UsageInfo::default();
    let normalized = normalize_digits(header);
    for part in normalized.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            let num = v.trim().parse::<u64>().ok();
            match k.trim().to_ascii_lowercase().as_str() {
                "upload" => info.upload_bytes = num,
                "download" => info.download_bytes = num,
                "total" => info.total_bytes = num,
                "expire" => info.expire_unix_secs = num.filter(|&x| x > 0),
                _ => {}
            }
        }
    }
    if let Some(total) = info.total_bytes {
        let used = info
            .upload_bytes
            .unwrap_or(0)
            .saturating_add(info.download_bytes.unwrap_or(0));
        info.remaining_bytes = Some(total.saturating_sub(used));
    }
    info
}

/// Parse a `profile-update-interval` header value in hours (e.g. `"12"`, `"24h"`).
pub fn parse_profile_update_interval(header: &str) -> Option<u32> {
    let normalized = normalize_digits(header);
    let cleaned = normalized
        .trim()
        .trim_end_matches(|c: char| c.eq_ignore_ascii_case(&'h') || c.is_whitespace());
    cleaned.parse::<u32>().ok().filter(|&h| h > 0)
}

/// Extract usage, remaining bytes/days, and Jalali expiry date from remark text.
pub fn parse_usage_from_text(text: &str) -> UsageInfo {
    let mut info = UsageInfo::default();
    let normalized = normalize_digits(text);
    info.jalali_expiry = find_jalali_date(&normalized);
    info.remaining_days = find_remaining_days(&normalized);
    info.remaining_bytes = find_remaining_bytes(&normalized);
    info
}

/// Extract an uppercase ISO-3166 alpha-2 country code from emoji flags, tags, or names.
pub fn extract_country_code(raw: &str) -> Option<String> {
    // 1. Regional indicator flag pair (e.g. 🇩🇪 -> DE).
    let chars: Vec<char> = raw.chars().collect();
    for pair in chars.windows(2) {
        if (0x1F1E6..=0x1F1FF).contains(&(pair[0] as u32))
            && (0x1F1E6..=0x1F1FF).contains(&(pair[1] as u32))
        {
            let c1 = (b'A' + (pair[0] as u32 - 0x1F1E6) as u8) as char;
            let c2 = (b'A' + (pair[1] as u32 - 0x1F1E6) as u8) as char;
            return Some(format!("{c1}{c2}"));
        }
    }

    // 2. Bracketed or delimited two-letter ISO codes.
    const KNOWN_CODES: &[&str] = &[
        "DE", "NL", "US", "GB", "UK", "FR", "FI", "TR", "JP", "SG", "CA", "CH", "SE", "PL", "RU",
        "IR", "AE", "IT", "ES", "AT", "NO", "DK", "BE", "HK", "KR", "IN", "BR", "AU",
    ];
    for tok in raw.split(|c: char| !c.is_ascii_alphanumeric()) {
        if tok.len() == 2 && tok.bytes().all(|b| b.is_ascii_uppercase()) {
            if KNOWN_CODES.contains(&tok) {
                return Some(if tok == "UK" { "GB" } else { tok }.to_string());
            }
        }
    }

    // 3. Common English and Persian country names.
    let lower = raw.to_ascii_lowercase();
    const NAMES: &[(&str, &str)] = &[
        ("germany", "DE"),
        ("آلمان", "DE"),
        ("netherlands", "NL"),
        ("هلند", "NL"),
        ("united states", "US"),
        ("usa", "US"),
        ("آمریکا", "US"),
        ("امریکا", "US"),
        ("united kingdom", "GB"),
        ("england", "GB"),
        ("انگلیس", "GB"),
        ("france", "FR"),
        ("فرانسه", "FR"),
        ("finland", "FI"),
        ("فنلاند", "FI"),
        ("turkey", "TR"),
        ("ترکیه", "TR"),
        ("japan", "JP"),
        ("ژاپن", "JP"),
        ("singapore", "SG"),
        ("سنگاپور", "SG"),
        ("canada", "CA"),
        ("کانادا", "CA"),
        ("switzerland", "CH"),
        ("سوئیس", "CH"),
        ("sweden", "SE"),
        ("سوئد", "SE"),
        ("poland", "PL"),
        ("لهستان", "PL"),
        ("russia", "RU"),
        ("روسیه", "RU"),
        ("iran", "IR"),
        ("ایران", "IR"),
        ("uae", "AE"),
        ("dubai", "AE"),
        ("امارات", "AE"),
    ];
    for (needle, code) in NAMES {
        if lower.contains(needle) || raw.contains(needle) {
            return Some((*code).to_string());
        }
    }
    None
}

/// Percent-decode, sanitize, and extract country + usage metadata from a share-link remark.
pub fn parse_remark(raw: &str) -> SanitizedRemark {
    let decoded = percent_encoding::percent_decode_str(raw)
        .decode_utf8_lossy()
        .into_owned();
    let cleaned = strip_invisible_and_markup(&decoded);
    let country_code = extract_country_code(&cleaned);
    let usage = parse_usage_from_text(&cleaned);
    SanitizedRemark {
        display_name: cleaned,
        country_code,
        usage,
    }
}

fn find_jalali_date(text: &str) -> Option<JalaliDate> {
    let bytes = text.as_bytes();
    if bytes.len() < 8 {
        return None;
    }
    let mut i = 0usize;
    while i + 8 <= bytes.len() {
        if bytes[i..i + 4].iter().all(u8::is_ascii_digit) {
            let sep = bytes[i + 4];
            if matches!(sep, b'/' | b'-') {
                if let Ok(year) = std::str::from_utf8(&bytes[i..i + 4])
                    .unwrap_or("")
                    .parse::<u16>()
                {
                    if (1300..=1500).contains(&year) {
                        let rest = &text[i + 5..];
                        let parts: Vec<&str> = rest.split(sep as char).take(2).collect();
                        if parts.len() == 2 {
                            let m_digits: String =
                                parts[0].chars().take_while(|c| c.is_ascii_digit()).collect();
                            let d_digits: String =
                                parts[1].chars().take_while(|c| c.is_ascii_digit()).collect();
                            if let (Ok(month), Ok(day)) =
                                (m_digits.parse::<u8>(), d_digits.parse::<u8>())
                            {
                                if (1..=12).contains(&month) && (1..=31).contains(&day) {
                                    return Some(JalaliDate { year, month, day });
                                }
                            }
                        }
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn find_remaining_days(text: &str) -> Option<u32> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    for (idx, tok) in tokens.iter().enumerate() {
        let low = tok.to_ascii_lowercase();
        let is_day_unit = matches!(low.as_str(), "day" | "days" | "d") || *tok == "روز";
        if is_day_unit && idx > 0 {
            if let Ok(n) = tokens[idx - 1]
                .trim_matches(|c: char| !c.is_ascii_digit())
                .parse::<u32>()
            {
                return Some(n);
            }
        }
        if let Some(num) = low.strip_suffix('d') {
            if !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) {
                return num.parse::<u32>().ok();
            }
        }
    }
    None
}

fn find_remaining_bytes(text: &str) -> Option<u64> {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    for (idx, tok) in tokens.iter().enumerate() {
        let low = tok.to_ascii_lowercase();
        let mult: Option<u64> = if matches!(low.as_str(), "gb" | "gib") || *tok == "گیگابایت" || *tok == "گیگ" {
            Some(1_073_741_824)
        } else if matches!(low.as_str(), "mb" | "mib") || *tok == "مگابایت" || *tok == "مگ" {
            Some(1_048_576)
        } else if matches!(low.as_str(), "tb" | "tib") || *tok == "ترابایت" {
            Some(1_099_511_627_776)
        } else {
            None
        };
        if let Some(unit) = mult {
            if idx > 0 {
                let raw_num = tokens[idx - 1].trim_matches(|c: char| !c.is_ascii_digit() && c != '.');
                if let Ok(val) = raw_num.parse::<f64>() {
                    if val >= 0.0 && val.is_finite() {
                        return Some((val * unit as f64) as u64);
                    }
                }
            }
        }
        for (suffix, unit) in [("gb", 1_073_741_824u64), ("mb", 1_048_576u64), ("tb", 1_099_511_627_776u64)] {
            if let Some(prefix) = low.strip_suffix(suffix) {
                if let Ok(val) = prefix.parse::<f64>() {
                    if val >= 0.0 && val.is_finite() {
                        return Some((val * unit as f64) as u64);
                    }
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_zero_width_html_and_backticks() {
        let dirty = "<b>\u{200B}Fast\u{200C}</b> `Node` <script>x</script>\u{FEFF}  DE ";
        assert_eq!(strip_invisible_and_markup(dirty), "Fast Node x DE");
    }

    #[test]
    fn parses_userinfo_and_update_interval_headers() {
        let info = parse_subscription_userinfo("upload=100; download=400; total=1000; expire=1800000000");
        assert_eq!(info.upload_bytes, Some(100));
        assert_eq!(info.download_bytes, Some(400));
        assert_eq!(info.total_bytes, Some(1000));
        assert_eq!(info.remaining_bytes, Some(500));
        assert_eq!(info.expire_unix_secs, Some(1_800_000_000));
        assert_eq!(parse_profile_update_interval("12"), Some(12));
        assert_eq!(parse_profile_update_interval("۲۴h"), Some(24));
        assert_eq!(parse_profile_update_interval("0"), None);
    }

    #[test]
    fn parses_persian_jalali_and_country_remarks() {
        let raw = "🇩🇪 آلمان | ۱۲.۵ گیگابایت باقی مانده | ۱۸ روز | ۱۴۰۵/۰۱/۰۱";
        let remark = parse_remark(raw);
        assert_eq!(remark.country_code.as_deref(), Some("DE"));
        assert_eq!(remark.usage.remaining_days, Some(18));
        assert_eq!(
            remark.usage.jalali_expiry,
            Some(JalaliDate {
                year: 1405,
                month: 1,
                day: 1
            })
        );
        assert_eq!(remark.usage.jalali_expiry.unwrap().to_gregorian(), (2026, 3, 21));
        assert_eq!(
            remark.usage.remaining_bytes,
            Some((12.5 * 1_073_741_824.0) as u64)
        );
    }

    #[test]
    fn extracts_country_from_tags_and_names() {
        assert_eq!(extract_country_code("Server [NL] 01").as_deref(), Some("NL"));
        assert_eq!(extract_country_code("Tokyo Japan Fast").as_deref(), Some("JP"));
        assert_eq!(extract_country_code("هلند ویژه").as_deref(), Some("NL"));
        assert_eq!(extract_country_code("UK London").as_deref(), Some("GB"));
        assert_eq!(extract_country_code("No country here"), None);
    }
}

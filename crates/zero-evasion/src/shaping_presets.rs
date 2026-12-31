//! Named TLS ClientHello shaping presets (`s01`–`s12`) and adaptive strategy learning.
//!
//! Each preset maps cleanly onto existing `zero-evasion` primitives
//! ([`FragmentPolicy`], [`DecoyPolicy`], [`NoisePolicy`], [`RecordVersion`],
//! urgent OOB splitting, and empty record prefixes) so callers can select,
//! probe, and persist learned direct-DPI bypass strategies without external
//! serialization crates.

use std::fmt::Write as _;

use crate::decoy::{DecoyPolicy, Fooling, DEFAULT_TTL};
use crate::fragment::{FragmentPolicy, Packets};
use crate::noise::{NoiseEntry, NoisePacket, NoisePolicy};
use crate::urgent::RecordVersion;

/// Consecutive failures after which a preset is demoted behind healthy peers.
pub const DEMOTE_FAIL_STREAK: u32 = 2;

/// Identifiers for the 12 clean-room TLS ClientHello shaping presets (`s01`–`s12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShapingPresetId {
    S01,
    S02,
    S03,
    S04,
    S05,
    S06,
    S07,
    S08,
    S09,
    S10,
    S11,
    S12,
}

impl ShapingPresetId {
    pub const ALL: [Self; 12] = [
        Self::S01,
        Self::S02,
        Self::S03,
        Self::S04,
        Self::S05,
        Self::S06,
        Self::S07,
        Self::S08,
        Self::S09,
        Self::S10,
        Self::S11,
        Self::S12,
    ];

    pub const fn code(self) -> &'static str {
        match self {
            Self::S01 => "s01",
            Self::S02 => "s02",
            Self::S03 => "s03",
            Self::S04 => "s04",
            Self::S05 => "s05",
            Self::S06 => "s06",
            Self::S07 => "s07",
            Self::S08 => "s08",
            Self::S09 => "s09",
            Self::S10 => "s10",
            Self::S11 => "s11",
            Self::S12 => "s12",
        }
    }

    pub const fn slug(self) -> &'static str {
        match self {
            Self::S01 => "tiny-record-split",
            Self::S02 => "sni-midpoint-split",
            Self::S03 => "randomized-fragment",
            Self::S04 => "tcp-urgent-mix",
            Self::S05 => "decoy-ttl-low",
            Self::S06 => "decoy-md5",
            Self::S07 => "two-stage-fragment",
            Self::S08 => "alps-record-pad",
            Self::S09 => "conservative-split",
            Self::S10 => "aggressive-dpi",
            Self::S11 => "mobile-carrier-fast",
            Self::S12 => "udp-noise-quic-safe",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::S01 => "Tiny Record Split",
            Self::S02 => "SNI Midpoint Split",
            Self::S03 => "Randomized Fragment",
            Self::S04 => "TCP Urgent Mix",
            Self::S05 => "Decoy TTL Low",
            Self::S06 => "Decoy MD5",
            Self::S07 => "Two-Stage Fragment",
            Self::S08 => "ALPS Record Pad",
            Self::S09 => "Conservative Split",
            Self::S10 => "Aggressive DPI",
            Self::S11 => "Mobile Carrier Fast",
            Self::S12 => "UDP Noise QUIC Safe",
        }
    }

    pub fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|&item| item == self)
            .unwrap_or(0)
    }

    /// Parse a preset code (`s01`–`s12`, case-insensitive) or slug (`tiny-record-split`, etc.).
    pub fn parse(raw: &str) -> Option<Self> {
        let key = raw.trim().to_ascii_lowercase().replace('_', "-");
        Self::ALL
            .iter()
            .copied()
            .find(|id| id.code() == key || id.slug() == key)
    }
}

/// Concrete `zero-evasion` configuration produced by one shaping preset.
#[derive(Debug, Clone)]
pub struct ShapingPreset {
    pub id: ShapingPresetId,
    pub code: &'static str,
    pub slug: &'static str,
    pub display_name: &'static str,
    pub description: &'static str,
    pub fragment: Option<FragmentPolicy>,
    pub decoy: Option<DecoyPolicy>,
    pub noise: Option<NoisePolicy>,
    pub use_urgent_oob: bool,
    pub record_version: Option<RecordVersion>,
    pub empty_record_prefix: bool,
    pub quic_safe: bool,
}

/// Return all 12 built-in TLS ClientHello shaping presets in canonical order (`s01`–`s12`).
pub fn shaping_presets() -> Vec<ShapingPreset> {
    ShapingPresetId::ALL.into_iter().map(preset_by_id).collect()
}

/// Lookup a shaping preset by its code (`s01`–`s12`) or slug.
pub fn preset_by_code(code: &str) -> Option<ShapingPreset> {
    ShapingPresetId::parse(code).map(preset_by_id)
}

/// Materialize the concrete [`ShapingPreset`] for `id`.
pub fn preset_by_id(id: ShapingPresetId) -> ShapingPreset {
    let base = |description: &'static str| ShapingPreset {
        id,
        code: id.code(),
        slug: id.slug(),
        display_name: id.display_name(),
        description,
        fragment: None,
        decoy: None,
        noise: None,
        use_urgent_oob: false,
        record_version: None,
        empty_record_prefix: false,
        quic_safe: false,
    };

    match id {
        ShapingPresetId::S01 => ShapingPreset {
            fragment: Some(FragmentPolicy {
                packets: Packets::TlsHello,
                length_min: 16,
                length_max: 32,
                interval_min_ms: 1,
                interval_max_ms: 3,
                max_split_min: 0,
                max_split_max: 0,
                empty_records: 0,
                lead_lengths: Vec::new(),
                lead_delays: Vec::new(),
            }),
            ..base("Re-frames the TLS ClientHello into tiny 16–32 B records with short pacing.")
        },
        ShapingPresetId::S02 => ShapingPreset {
            fragment: Some(FragmentPolicy {
                packets: Packets::TlsSni,
                length_min: 1,
                length_max: 1,
                interval_min_ms: 0,
                interval_max_ms: 0,
                max_split_min: 0,
                max_split_max: 0,
                empty_records: 0,
                lead_lengths: Vec::new(),
                lead_delays: Vec::new(),
            }),
            ..base("Splits the ClientHello record directly inside the SNI second-level label.")
        },
        ShapingPresetId::S03 => ShapingPreset {
            fragment: Some(FragmentPolicy {
                packets: Packets::Range { from: 1, to: 1 },
                length_min: 24,
                length_max: 96,
                interval_min_ms: 1,
                interval_max_ms: 8,
                max_split_min: 6,
                max_split_max: 12,
                empty_records: 0,
                lead_lengths: Vec::new(),
                lead_delays: Vec::new(),
            }),
            ..base("Cuts the first TCP flight into 6–12 randomized 24–96 B segments.")
        },
        ShapingPresetId::S04 => ShapingPreset {
            use_urgent_oob: true,
            record_version: Some(RecordVersion::Default),
            empty_record_prefix: true,
            fragment: Some(FragmentPolicy {
                packets: Packets::TlsSni,
                length_min: 32,
                length_max: 64,
                interval_min_ms: 0,
                interval_max_ms: 0,
                max_split_min: 0,
                max_split_max: 0,
                empty_records: 0,
                lead_lengths: Vec::new(),
                lead_delays: Vec::new(),
            }),
            ..base("Combines TCP urgent OOB byte, 0x0304 record header, and empty record prefix.")
        },
        ShapingPresetId::S05 => ShapingPreset {
            decoy: Some(DecoyPolicy {
                name: "www.speedtest.net".into(),
                fooling: Fooling::Ttl,
                ttl: DEFAULT_TTL,
            }),
            fragment: Some(FragmentPolicy {
                packets: Packets::TlsSni,
                length_min: 40,
                length_max: 80,
                interval_min_ms: 0,
                interval_max_ms: 0,
                max_split_min: 0,
                max_split_max: 0,
                empty_records: 0,
                lead_lengths: Vec::new(),
                lead_delays: Vec::new(),
            }),
            ..base("Sends a low-TTL decoy ClientHello ahead of an SNI-split real handshake.")
        },
        ShapingPresetId::S06 => ShapingPreset {
            decoy: Some(DecoyPolicy {
                name: "www.cloudflare.com".into(),
                fooling: Fooling::Md5,
                ttl: 0,
            }),
            fragment: Some(FragmentPolicy {
                packets: Packets::TlsHello,
                length_min: 64,
                length_max: 128,
                interval_min_ms: 0,
                interval_max_ms: 0,
                max_split_min: 0,
                max_split_max: 0,
                empty_records: 0,
                lead_lengths: Vec::new(),
                lead_delays: Vec::new(),
            }),
            ..base("Uses TCP MD5SIG decoy fooling paired with coalesced TLS record splits.")
        },
        ShapingPresetId::S07 => ShapingPreset {
            empty_record_prefix: true,
            fragment: Some(FragmentPolicy {
                packets: Packets::TlsHello,
                length_min: 40,
                length_max: 80,
                interval_min_ms: 2,
                interval_max_ms: 6,
                max_split_min: 0,
                max_split_max: 0,
                empty_records: 1,
                lead_lengths: vec![(1, 3), (4, 12)],
                lead_delays: vec![(0, 0), (5, 15), (10, 25)],
            }),
            ..base("Two-stage staged prefix: empty record, tiny leading cuts, then paced tail.")
        },
        ShapingPresetId::S08 => ShapingPreset {
            empty_record_prefix: true,
            record_version: Some(RecordVersion::Default),
            fragment: Some(FragmentPolicy {
                packets: Packets::TlsHello,
                length_min: 80,
                length_max: 160,
                interval_min_ms: 0,
                interval_max_ms: 2,
                max_split_min: 0,
                max_split_max: 0,
                empty_records: 2,
                lead_lengths: vec![(5, 16)],
                lead_delays: Vec::new(),
            }),
            ..base("Pads the opening flight with two empty handshake records and 0x0304 version.")
        },
        ShapingPresetId::S09 => ShapingPreset {
            fragment: Some(FragmentPolicy::default()),
            ..base("Conservative 40–80 B first-flight split with minimal 1 ms latency overhead.")
        },
        ShapingPresetId::S10 => ShapingPreset {
            use_urgent_oob: true,
            empty_record_prefix: true,
            decoy: Some(DecoyPolicy {
                name: "www.speedtest.net".into(),
                fooling: Fooling::Auto,
                ttl: DEFAULT_TTL,
            }),
            fragment: Some(FragmentPolicy {
                packets: Packets::TlsHello,
                length_min: 8,
                length_max: 20,
                interval_min_ms: 3,
                interval_max_ms: 12,
                max_split_min: 10,
                max_split_max: 20,
                empty_records: 1,
                lead_lengths: vec![(1, 2), (2, 5)],
                lead_delays: vec![(2, 6), (4, 10)],
            }),
            ..base("Maximum layered bypass combining decoy, urgent OOB, empty record, and micro-splits.")
        },
        ShapingPresetId::S11 => ShapingPreset {
            record_version: Some(RecordVersion::Default),
            fragment: Some(FragmentPolicy {
                packets: Packets::TlsSni,
                length_min: 48,
                length_max: 96,
                interval_min_ms: 0,
                interval_max_ms: 0,
                max_split_min: 0,
                max_split_max: 0,
                empty_records: 0,
                lead_lengths: Vec::new(),
                lead_delays: Vec::new(),
            }),
            ..base("Single-flight coalesced SNI split + 0x0304 version tuned for high-RTT mobile links.")
        },
        ShapingPresetId::S12 => ShapingPreset {
            quic_safe: true,
            fragment: Some(FragmentPolicy {
                packets: Packets::TlsSni,
                length_min: 48,
                length_max: 96,
                interval_min_ms: 0,
                interval_max_ms: 0,
                max_split_min: 0,
                max_split_max: 0,
                empty_records: 0,
                lead_lengths: Vec::new(),
                lead_delays: Vec::new(),
            }),
            noise: Some(NoisePolicy {
                entries: vec![
                    NoiseEntry {
                        packet: NoisePacket::Quic {
                            length_min: 64,
                            length_max: 140,
                        },
                        delay_min_ms: 1,
                        delay_max_ms: 4,
                        count: 3,
                    },
                    NoiseEntry {
                        packet: NoisePacket::Rand {
                            length_min: 40,
                            length_max: 90,
                            byte_min: 0,
                            byte_max: 255,
                        },
                        delay_min_ms: 1,
                        delay_max_ms: 5,
                        count: 2,
                    },
                ],
            }),
            ..base("QUIC-safe UDP decoy knock sequence paired with coalesced TLS SNI splitting.")
        },
    }
}

/// Per-preset observed performance tracked by [`DirectStrategyLearner`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PresetStats {
    pub ok_count: u64,
    pub fail_count: u64,
    pub fail_streak: u32,
    pub ok_streak: u32,
    pub avg_latency_ms: Option<f64>,
    pub last_latency_ms: Option<u32>,
    pub demoted: bool,
}

impl PresetStats {
    pub fn attempts(&self) -> u64 {
        self.ok_count.saturating_add(self.fail_count)
    }

    pub fn success_rate(&self) -> f64 {
        let total = self.attempts();
        if total == 0 {
            0.0
        } else {
            self.ok_count as f64 / total as f64
        }
    }
}

/// Tracks per-preset success, failure, latency, and streak state for direct DPI shaping.
///
/// Any preset reaching [`DEMOTE_FAIL_STREAK`] consecutive failures is demoted
/// behind non-demoted peers; a subsequent success clears its failure streak and
/// restores it. State serializes cleanly to/from JSON without external crates.
#[derive(Debug, Clone, PartialEq)]
pub struct DirectStrategyLearner {
    stats: Vec<(ShapingPresetId, PresetStats)>,
}

impl Default for DirectStrategyLearner {
    fn default() -> Self {
        Self::new()
    }
}

impl DirectStrategyLearner {
    pub fn new() -> Self {
        let stats = ShapingPresetId::ALL
            .into_iter()
            .map(|id| (id, PresetStats::default()))
            .collect();
        Self { stats }
    }

    fn entry_mut(&mut self, id: ShapingPresetId) -> &mut PresetStats {
        let idx = id.index();
        &mut self.stats[idx].1
    }

    /// Record a successful connection using `id` and its observed handshake latency.
    pub fn record_success(&mut self, id: ShapingPresetId, latency_ms: u32) {
        let st = self.entry_mut(id);
        st.ok_count = st.ok_count.saturating_add(1);
        st.ok_streak = st.ok_streak.saturating_add(1);
        st.fail_streak = 0;
        st.demoted = false;
        st.last_latency_ms = Some(latency_ms);
        st.avg_latency_ms = Some(match st.avg_latency_ms {
            Some(prev) => prev * 0.7 + f64::from(latency_ms) * 0.3,
            None => f64::from(latency_ms),
        });
    }

    /// Record a failed connection using `id`, demoting it when `fail_streak >= DEMOTE_FAIL_STREAK`.
    pub fn record_failure(&mut self, id: ShapingPresetId) {
        let st = self.entry_mut(id);
        st.fail_count = st.fail_count.saturating_add(1);
        st.fail_streak = st.fail_streak.saturating_add(1);
        st.ok_streak = 0;
        if st.fail_streak >= DEMOTE_FAIL_STREAK {
            st.demoted = true;
        }
    }

    pub fn stats(&self, id: ShapingPresetId) -> &PresetStats {
        &self.stats[id.index()].1
    }

    pub fn is_demoted(&self, id: ShapingPresetId) -> bool {
        self.stats(id).demoted
    }

    /// Pick the highest-ranked preset under current observations.
    pub fn best_preset(&self) -> ShapingPresetId {
        self.ranked_presets()[0]
    }

    /// Return all 12 presets sorted best-first.
    ///
    /// Ordering tiers:
    /// 1. Non-demoted presets with at least one success (by smoothed win rate,
    ///    then lower average latency, then preset index).
    /// 2. Non-demoted untried presets (in canonical `s01`..`s12` order).
    /// 3. Non-demoted presets with only failures so far (`fail_streak == 1`).
    /// 4. Demoted presets (lowest `fail_streak`, highest `ok_count`, then index).
    pub fn ranked_presets(&self) -> Vec<ShapingPresetId> {
        let mut ranked: Vec<(ShapingPresetId, &PresetStats)> =
            self.stats.iter().map(|(id, st)| (*id, st)).collect();
        ranked.sort_by(|(id_a, a), (id_b, b)| {
            let tier = |s: &PresetStats| -> u8 {
                if s.demoted {
                    3
                } else if s.ok_count > 0 {
                    0
                } else if s.fail_count == 0 {
                    1
                } else {
                    2
                }
            };
            let ta = tier(a);
            let tb = tier(b);
            if ta != tb {
                return ta.cmp(&tb);
            }
            match ta {
                0 => {
                    let score_a = (a.ok_count as f64 + 1.0) / (a.attempts() as f64 + 2.0);
                    let score_b = (b.ok_count as f64 + 1.0) / (b.attempts() as f64 + 2.0);
                    score_b
                        .partial_cmp(&score_a)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| {
                            let la = a.avg_latency_ms.unwrap_or(f64::INFINITY);
                            let lb = b.avg_latency_ms.unwrap_or(f64::INFINITY);
                            la.partial_cmp(&lb).unwrap_or(std::cmp::Ordering::Equal)
                        })
                        .then_with(|| id_a.index().cmp(&id_b.index()))
                }
                3 => a
                    .fail_streak
                    .cmp(&b.fail_streak)
                    .then_with(|| b.ok_count.cmp(&a.ok_count))
                    .then_with(|| id_a.index().cmp(&id_b.index())),
                _ => id_a.index().cmp(&id_b.index()),
            }
        });
        ranked.into_iter().map(|(id, _)| id).collect()
    }

    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Serialize learner state to deterministic JSON.
    pub fn to_json(&self) -> String {
        let mut out = String::from("{\"presets\":{");
        for (i, (id, st)) in self.stats.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "\"{}\":{{\"ok\":{},\"fail\":{},\"fail_streak\":{},\"ok_streak\":{},\"avg_latency_ms\":",
                id.code(),
                st.ok_count,
                st.fail_count,
                st.fail_streak,
                st.ok_streak,
            );
            match st.avg_latency_ms {
                Some(v) if v.is_finite() => {
                    let _ = write!(out, "{v:.3}");
                }
                _ => out.push_str("null"),
            }
            out.push_str(",\"last_latency_ms\":");
            match st.last_latency_ms {
                Some(v) => {
                    let _ = write!(out, "{v}");
                }
                None => out.push_str("null"),
            }
            let _ = write!(out, ",\"demoted\":{}}}", st.demoted);
        }
        out.push_str("}}");
        out
    }

    /// Restore learner state from JSON produced by [`Self::to_json`].
    pub fn from_json(raw: &str) -> Result<Self, String> {
        let root = parse_json(raw)?;
        let presets_obj = match root {
            JVal::Object(entries) => entries
                .into_iter()
                .find(|(k, _)| k == "presets")
                .map(|(_, v)| v)
                .ok_or_else(|| "missing 'presets' object".to_string())?,
            _ => return Err("learner JSON root must be an object".into()),
        };
        let entries = match presets_obj {
            JVal::Object(e) => e,
            _ => return Err("'presets' must be a JSON object".into()),
        };

        let mut learner = Self::new();
        for (code, val) in entries {
            let id = ShapingPresetId::parse(&code)
                .ok_or_else(|| format!("unknown shaping preset code '{code}'"))?;
            let fields = match val {
                JVal::Object(f) => f,
                _ => return Err(format!("stats for '{code}' must be a JSON object")),
            };
            let st = learner.entry_mut(id);
            for (k, v) in fields {
                match k.as_str() {
                    "ok" | "ok_count" => {
                        st.ok_count = v.as_u64().ok_or("invalid 'ok' count")?;
                    }
                    "fail" | "fail_count" => {
                        st.fail_count = v.as_u64().ok_or("invalid 'fail' count")?;
                    }
                    "fail_streak" => {
                        st.fail_streak = v.as_u32().ok_or("invalid 'fail_streak'")?;
                    }
                    "ok_streak" => {
                        st.ok_streak = v.as_u32().ok_or("invalid 'ok_streak'")?;
                    }
                    "avg_latency_ms" => {
                        st.avg_latency_ms = match v {
                            JVal::Null => None,
                            JVal::Number(n) if n.is_finite() && n >= 0.0 => Some(n),
                            _ => return Err("invalid 'avg_latency_ms'".into()),
                        };
                    }
                    "last_latency_ms" => {
                        st.last_latency_ms = match v {
                            JVal::Null => None,
                            other => Some(other.as_u32().ok_or("invalid 'last_latency_ms'")?),
                        };
                    }
                    "demoted" => {
                        st.demoted = v.as_bool().ok_or("invalid 'demoted' flag")?;
                    }
                    _ => {}
                }
            }
            if st.fail_streak >= DEMOTE_FAIL_STREAK {
                st.demoted = true;
            }
        }
        Ok(learner)
    }
}

// ---------------------------------------------------------------------------
// Minimal self-contained JSON parser for `DirectStrategyLearner` persistence
// ---------------------------------------------------------------------------

enum JVal {
    Null,
    Bool(bool),
    Number(f64),
    String,
    Array,
    Object(Vec<(String, JVal)>),
}

impl JVal {
    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Number(n) if n.is_finite() && *n >= 0.0 && n.fract() == 0.0 => Some(*n as u64),
            _ => None,
        }
    }

    fn as_u32(&self) -> Option<u32> {
        self.as_u64().and_then(|v| u32::try_from(v).ok())
    }
}

fn parse_json(input: &str) -> Result<JVal, String> {
    let mut p = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    p.skip_ws();
    let v = p.parse_val(0)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(format!("trailing JSON bytes at {}", p.pos));
    }
    Ok(v)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn parse_val(&mut self, depth: usize) -> Result<JVal, String> {
        if depth > 16 {
            return Err("JSON nesting too deep".into());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'n') => {
                self.expect(b"null")?;
                Ok(JVal::Null)
            }
            Some(b't') => {
                self.expect(b"true")?;
                Ok(JVal::Bool(true))
            }
            Some(b'f') => {
                self.expect(b"false")?;
                Ok(JVal::Bool(false))
            }
            Some(b'"') => {
                self.parse_str()?;
                Ok(JVal::String)
            }
            Some(b'[') => self.parse_arr(depth + 1),
            Some(b'{') => self.parse_obj(depth + 1),
            Some(b'-' | b'0'..=b'9') => self.parse_num(),
            _ => Err(format!("unexpected JSON token at byte {}", self.pos)),
        }
    }

    fn expect(&mut self, pat: &[u8]) -> Result<(), String> {
        if self.bytes[self.pos..].starts_with(pat) {
            self.pos += pat.len();
            Ok(())
        } else {
            Err(format!("invalid JSON literal at byte {}", self.pos))
        }
    }

    fn parse_str(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err("expected '\"'".into());
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.peek().ok_or("unterminated JSON escape")?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        _ => return Err("unsupported JSON escape".into()),
                    }
                }
                c if c < 0x80 => out.push(c as char),
                _ => return Err("non-ASCII byte in learner JSON string".into()),
            }
        }
        Err("unterminated JSON string".into())
    }

    fn parse_num(&mut self) -> Result<JVal, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while matches!(self.peek(), Some(b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')) {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 number".to_string())?;
        let n = s
            .parse::<f64>()
            .map_err(|_| format!("invalid JSON number '{s}'"))?;
        if !n.is_finite() {
            return Err("non-finite JSON number".into());
        }
        Ok(JVal::Number(n))
    }

    fn parse_arr(&mut self, depth: usize) -> Result<JVal, String> {
        self.pos += 1;
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JVal::Array);
        }
        loop {
            let _ = self.parse_val(depth)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JVal::Array);
                }
                _ => return Err("expected ',' or ']'".into()),
            }
        }
    }

    fn parse_obj(&mut self, depth: usize) -> Result<JVal, String> {
        self.pos += 1;
        self.skip_ws();
        let mut entries = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JVal::Object(entries));
        }
        loop {
            self.skip_ws();
            let k = self.parse_str()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected ':'".into());
            }
            self.pos += 1;
            let v = self.parse_val(depth)?;
            entries.push((k, v));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JVal::Object(entries));
                }
                _ => return Err("expected ',' or '}'".into()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_twelve_distinct_presets_s01_to_s12() {
        let all = shaping_presets();
        assert_eq!(all.len(), 12);
        for (i, preset) in all.iter().enumerate() {
            let expected_code = format!("s{:02}", i + 1);
            assert_eq!(preset.code, expected_code);
            assert_eq!(ShapingPresetId::parse(&expected_code), Some(preset.id));
            assert_eq!(ShapingPresetId::parse(preset.slug), Some(preset.id));
            assert_eq!(preset_by_code(&expected_code).unwrap().slug, preset.slug);
            assert!(
                preset.fragment.is_some()
                    || preset.decoy.is_some()
                    || preset.noise.is_some()
                    || preset.use_urgent_oob
            );
        }
        assert!(preset_by_code("s13").is_none());
        assert!(preset_by_code("unknown").is_none());

        let s05 = preset_by_id(ShapingPresetId::S05);
        assert_eq!(s05.decoy.as_ref().unwrap().fooling, Fooling::Ttl);
        let s06 = preset_by_id(ShapingPresetId::S06);
        assert_eq!(s06.decoy.as_ref().unwrap().fooling, Fooling::Md5);
        let s12 = preset_by_id(ShapingPresetId::S12);
        assert!(s12.quic_safe);
        assert!(!s12.noise.as_ref().unwrap().is_empty());
    }

    #[test]
    fn learner_selects_best_demotes_streak_and_recovers() {
        let mut learner = DirectStrategyLearner::new();
        assert_eq!(learner.best_preset(), ShapingPresetId::S01);

        // Two failures demote s01, so s02 moves ahead.
        learner.record_failure(ShapingPresetId::S01);
        assert!(!learner.is_demoted(ShapingPresetId::S01));
        learner.record_failure(ShapingPresetId::S01);
        assert!(learner.is_demoted(ShapingPresetId::S01));
        assert_eq!(learner.best_preset(), ShapingPresetId::S02);

        // Fast reliable s04 beats slower s03.
        learner.record_success(ShapingPresetId::S03, 450);
        learner.record_success(ShapingPresetId::S04, 120);
        assert_eq!(learner.best_preset(), ShapingPresetId::S04);

        // One success clears demotion and fail streak.
        learner.record_success(ShapingPresetId::S01, 90);
        assert!(!learner.is_demoted(ShapingPresetId::S01));
        assert_eq!(learner.stats(ShapingPresetId::S01).fail_streak, 0);
        assert_eq!(learner.stats(ShapingPresetId::S01).last_latency_ms, Some(90));
    }

    #[test]
    fn learner_all_demoted_still_selects_lowest_streak() {
        let mut learner = DirectStrategyLearner::new();
        for id in ShapingPresetId::ALL {
            learner.record_failure(id);
            learner.record_failure(id);
            if id != ShapingPresetId::S09 {
                learner.record_failure(id);
            }
        }
        assert!(ShapingPresetId::ALL.iter().all(|&id| learner.is_demoted(id)));
        assert_eq!(learner.best_preset(), ShapingPresetId::S09);
    }

    #[test]
    fn learner_json_round_trip() {
        let mut learner = DirectStrategyLearner::new();
        learner.record_success(ShapingPresetId::S02, 180);
        learner.record_success(ShapingPresetId::S02, 220);
        learner.record_failure(ShapingPresetId::S05);
        learner.record_failure(ShapingPresetId::S05);

        let json = learner.to_json();
        let restored = DirectStrategyLearner::from_json(&json).unwrap();
        assert_eq!(restored.stats(ShapingPresetId::S02).ok_count, 2);
        assert_eq!(restored.stats(ShapingPresetId::S02).last_latency_ms, Some(220));
        assert!(restored.is_demoted(ShapingPresetId::S05));
        assert_eq!(restored.best_preset(), ShapingPresetId::S02);
        assert_eq!(restored.to_json(), json);

        // Rejects invalid preset code and bad root.
        assert!(DirectStrategyLearner::from_json("{\"presets\":{\"s99\":{}}}").is_err());
        assert!(DirectStrategyLearner::from_json("[]").is_err());
    }
}

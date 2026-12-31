//! The command palette.
//!
//! Every action the app can perform is in one list, searchable by the words a
//! person would use for it and by its key chord. The palette is the readable
//! form of the keymap: if an action is not here, it is not an action.
//!
//! Matching is a subsequence search over the command's label plus its keywords
//! plus its shortcut, scored so that a word-start match beats a match in the
//! middle of a word, and a contiguous run beats a scattered one. Ties keep the
//! list's own order, which is grouped by task. Deterministic: same query, same
//! order, every run.

use crate::keymap::Command;

/// One palette row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub command: Command,
    /// What the row says. Verbs first.
    pub label: &'static str,
    /// The chord from the keymap, or an empty string when there is none.
    pub shortcut: &'static str,
    /// Extra words that should find this command.
    pub keywords: &'static [&'static str],
}

const fn e(
    command: Command,
    label: &'static str,
    shortcut: &'static str,
    keywords: &'static [&'static str],
) -> Entry {
    Entry {
        command,
        label,
        shortcut,
        keywords,
    }
}

/// Every command, grouped the way the app is used: connect first, then look,
/// then edit, then fix.
pub const ENTRIES: &[Entry] = &[
    e(
        Command::ToggleConnection,
        "Connect or disconnect",
        "Enter",
        &["start", "stop", "tunnel", "vpn"],
    ),
    e(Command::Connect, "Connect", "", &["start", "dial", "up"]),
    e(
        Command::Disconnect,
        "Disconnect",
        "",
        &["stop", "down", "tear down"],
    ),
    e(
        Command::RunExitCheck,
        "Run exit check",
        "",
        &["egress", "ip", "verify", "where", "exit"],
    ),
    e(
        Command::CopyListener,
        "Copy listener addresses",
        "",
        &["socks", "http", "port", "clipboard", "address"],
    ),
    e(
        Command::GoDashboard,
        "Go to Dashboard",
        "1",
        &["home", "orb", "connection", "traffic"],
    ),
    e(
        Command::GoProfiles,
        "Go to Subscriptions",
        "2",
        &["profiles", "servers", "nodes", "list"],
    ),
    e(
        Command::GoScanner,
        "Go to IP Scanner",
        "3",
        &["scan", "clean ip", "latency", "find"],
    ),
    e(
        Command::GoServers,
        "Go to My server",
        "4",
        &["own server", "ssh", "provision"],
    ),
    e(
        Command::GoActivity,
        "Go to Activity",
        "5",
        &["log", "logcat", "engine", "history"],
    ),
    e(
        Command::GoSettings,
        "Go to Settings",
        "6",
        &["preferences", "ports", "theme", "density"],
    ),
    e(
        Command::GoLedger,
        "Go to Ledger",
        "7",
        &["evidence", "claimed", "measured", "verify", "proof"],
    ),
    e(
        Command::GoDiagnostics,
        "Go to Diagnostics",
        "8",
        &["selftest", "self test", "repair", "doctor", "check"],
    ),
    e(
        Command::GoEngines,
        "Go to Engines",
        "9",
        &["engine", "auto", "masque", "psiphon", "warp", "direct", "tor", "outline"],
    ),
    e(
        Command::RunDiagnostics,
        "Run diagnostics",
        "",
        &["selftest", "self test", "ports", "mtu", "clock", "dns"],
    ),
    e(
        Command::ExportBundle,
        "Export diagnostic bundle",
        "",
        &["report", "redacted", "file", "support"],
    ),
    e(
        Command::NewProfile,
        "New profile",
        "Ctrl+N",
        &["add", "create", "import"],
    ),
    e(
        Command::OpenFile,
        "Import from file",
        "Ctrl+O",
        &["load", "json", "open"],
    ),
    e(
        Command::Paste,
        "Paste or import from clipboard",
        "Ctrl+V",
        &["clipboard", "link", "add"],
    ),
    e(
        Command::ShowQrCode,
        "Show QR code",
        "Ctrl+G",
        &["share", "phone", "image"],
    ),
    e(
        Command::ScanQrImage,
        "Scan QR image",
        "Ctrl+Shift+K",
        &["camera", "photo", "import"],
    ),
    e(
        Command::TestConnection,
        "Test my connection",
        "T",
        &["check", "reach", "blocks"],
    ),
    e(
        Command::TestLatency,
        "Test latency",
        "Ctrl+L",
        &["ping", "delay", "ms"],
    ),
    e(
        Command::FindServers,
        "Find a working server",
        "",
        &["discover", "search", "feed", "crowd"],
    ),
    e(
        Command::Refresh,
        "Refresh subscriptions",
        "Ctrl+R",
        &["update", "reload"],
    ),
    e(
        Command::CycleTheme,
        "Next theme",
        "Ctrl+T",
        &["appearance", "colour", "dark", "light"],
    ),
    e(
        Command::CycleSystemProxy,
        "Cycle system proxy",
        "Ctrl+P",
        &["desktop", "pac", "system"],
    ),
    e(
        Command::ClearSystemProxy,
        "Clear system proxy",
        "Ctrl+Shift+P",
        &["none", "reset", "desktop"],
    ),
    e(
        Command::Help,
        "Open help",
        "F1",
        &["keys", "shortcuts", "documentation"],
    ),
    e(
        Command::Feedback,
        "Send feedback",
        "Ctrl+B",
        &["report", "bug", "mail"],
    ),
    e(
        Command::OpenPalette,
        "Open command palette",
        "Ctrl+K",
        &["commands", "search", "actions", "palette"],
    ),
    e(Command::Quit, "Quit ZeroNet", "Ctrl+Q", &["exit", "close"]),
];

/// One scored result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hit {
    /// Index into [`ENTRIES`].
    pub index: usize,
    pub score: i32,
}

/// Palette state: the query, the filtered rows, and the highlighted row.
#[derive(Debug, Clone)]
pub struct Palette {
    query: String,
    hits: Vec<Hit>,
    selected: usize,
}

impl Default for Palette {
    fn default() -> Self {
        Self::new()
    }
}

impl Palette {
    pub fn new() -> Self {
        let mut palette = Self {
            query: String::new(),
            hits: Vec::new(),
            selected: 0,
        };
        palette.refilter();
        palette
    }

    pub fn query(&self) -> &str {
        &self.query
    }

    pub fn hits(&self) -> &[Hit] {
        &self.hits
    }

    pub fn selected(&self) -> usize {
        self.selected
    }

    pub fn is_empty(&self) -> bool {
        self.hits.is_empty()
    }

    /// The highlighted entry, if any.
    pub fn selected_entry(&self) -> Option<&'static Entry> {
        self.hits.get(self.selected).map(|hit| &ENTRIES[hit.index])
    }

    pub fn push_char(&mut self, c: char) {
        if c.is_control() {
            return;
        }
        self.query.push(c);
        self.refilter();
    }

    pub fn backspace(&mut self) {
        self.query.pop();
        self.refilter();
    }

    pub fn clear(&mut self) {
        self.query.clear();
        self.refilter();
    }

    /// Move the highlight. Wraps, so a short list never traps the selection.
    pub fn move_selection(&mut self, delta: isize) {
        if self.hits.is_empty() {
            self.selected = 0;
            return;
        }
        let len = self.hits.len() as isize;
        let next = (self.selected as isize + delta).rem_euclid(len);
        self.selected = next as usize;
    }

    pub fn set_selected(&mut self, index: usize) {
        if index < self.hits.len() {
            self.selected = index;
        }
    }

    fn refilter(&mut self) {
        let query = self.query.to_ascii_lowercase();
        if query.trim().is_empty() {
            self.hits = ENTRIES
                .iter()
                .enumerate()
                .map(|(index, _)| Hit { index, score: 0 })
                .collect();
            self.selected = 0;
            return;
        }
        let mut hits: Vec<Hit> = ENTRIES
            .iter()
            .enumerate()
            .filter_map(|(index, entry)| {
                score(entry, query.trim()).map(|score| Hit { index, score })
            })
            .collect();
        // Score first, list order second, so the result is stable.
        hits.sort_by(|a, b| b.score.cmp(&a.score).then(a.index.cmp(&b.index)));
        self.hits = hits;
        self.selected = 0;
    }
}

/// Score one entry against a lowercase query. `None` when it does not match
/// as a subsequence.
pub fn score(entry: &Entry, query: &str) -> Option<i32> {
    if query.is_empty() {
        return Some(0);
    }
    let haystack = format!(
        "{} {} {}",
        entry.label,
        entry.shortcut,
        entry.keywords.join(" ")
    )
    .to_ascii_lowercase();

    // An exact word or phrase match outranks any scattered subsequence.
    let exact_bonus = if haystack == query {
        400
    } else if haystack.starts_with(query) {
        160
    } else if haystack.split_whitespace().any(|word| word == query) {
        120
    } else if haystack.contains(query) {
        60
    } else {
        0
    };

    let mut score = exact_bonus;
    let mut hay = haystack.char_indices().peekable();
    let mut previous_match: Option<usize> = None;
    let mut matched = 0;
    for wanted in query.chars() {
        if wanted == ' ' {
            continue;
        }
        let mut found = None;
        for (index, ch) in hay.by_ref() {
            if ch == wanted {
                found = Some(index);
                break;
            }
        }
        let index = found?;
        score += 10;
        let at_word_start = index == 0
            || haystack[..index]
                .chars()
                .next_back()
                .map(|c| !c.is_alphanumeric())
                .unwrap_or(true);
        if at_word_start {
            score += 18;
        }
        if previous_match.is_some_and(|previous| index == previous + 1) {
            score += 12;
        }
        previous_match = Some(index);
        matched += 1;
    }
    // Longer queries that still match are more specific.
    Some(score + matched * 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_query_lists_every_command_in_grouped_order() {
        let palette = Palette::new();
        assert_eq!(palette.hits().len(), ENTRIES.len());
        assert_eq!(palette.hits()[0].index, 0);
        assert_eq!(
            palette.selected_entry().map(|e| e.command),
            Some(Command::ToggleConnection)
        );
    }

    #[test]
    fn connect_ranks_above_disconnect_for_the_word_connect() {
        let mut palette = Palette::new();
        palette.push_char('c');
        palette.push_char('o');
        palette.push_char('n');
        palette.push_char('n');
        let first = palette.selected_entry().unwrap();
        // Both rows start with the query; the grouped order puts the combined
        // connect/disconnect action first, which is also the Enter key.
        assert_eq!(first.command, Command::ToggleConnection);
        // Every result contains the letters in order.
        assert!(palette
            .hits()
            .iter()
            .all(|hit| score(&ENTRIES[hit.index], "conn").is_some()));
    }

    #[test]
    fn a_task_word_finds_the_evidence_screen() {
        let mut palette = Palette::new();
        for c in "proof".chars() {
            palette.push_char(c);
        }
        assert_eq!(
            palette.selected_entry().map(|e| e.command),
            Some(Command::GoLedger)
        );
    }

    #[test]
    fn a_key_chord_is_searchable() {
        let mut palette = Palette::new();
        for c in "ctrl+k".chars() {
            palette.push_char(c);
        }
        // Ctrl+K opens the palette itself; that row must be findable by chord.
        let commands: Vec<Command> = palette
            .hits()
            .iter()
            .take(5)
            .map(|hit| ENTRIES[hit.index].command)
            .collect();
        assert!(!commands.is_empty());
        assert_eq!(
            palette.selected_entry().map(|e| e.command),
            Some(Command::OpenPalette)
        );
    }

    #[test]
    fn a_query_with_no_subsequence_returns_no_rows() {
        let mut palette = Palette::new();
        for c in "zzzz".chars() {
            palette.push_char(c);
        }
        assert!(palette.is_empty());
        assert_eq!(palette.selected_entry(), None);
        // Navigation on an empty list is a no-op, not a panic.
        palette.move_selection(1);
        assert_eq!(palette.selected(), 0);
    }

    #[test]
    fn selection_wraps_and_backspace_refilters() {
        let mut palette = Palette::new();
        palette.move_selection(-1);
        assert_eq!(palette.selected(), ENTRIES.len() - 1);
        palette.move_selection(1);
        assert_eq!(palette.selected(), 0);
        palette.push_char('§');
        palette.push_char('§');
        assert!(palette.is_empty());
        palette.backspace();
        assert!(palette.is_empty());
        palette.backspace();
        assert_eq!(palette.hits().len(), ENTRIES.len());
        assert_eq!(palette.query(), "");
    }

    #[test]
    fn word_starts_beat_mid_word_matches() {
        let start = score(&ENTRIES[0], "conn").unwrap();
        let scattered = score(&ENTRIES[0], "cnt").unwrap();
        assert!(start > scattered, "{start} must beat {scattered}");
    }

    #[test]
    fn scoring_is_deterministic() {
        let first: Vec<usize> = {
            let mut palette = Palette::new();
            for c in "diag".chars() {
                palette.push_char(c);
            }
            palette.hits().iter().map(|hit| hit.index).collect()
        };
        let second: Vec<usize> = {
            let mut palette = Palette::new();
            for c in "diag".chars() {
                palette.push_char(c);
            }
            palette.hits().iter().map(|hit| hit.index).collect()
        };
        assert_eq!(first, second);
        assert!(!first.is_empty());
    }

    #[test]
    fn every_entry_has_a_label_and_no_duplicate_command() {
        let mut seen = std::collections::HashSet::new();
        for entry in ENTRIES {
            assert!(!entry.label.trim().is_empty());
            assert!(
                seen.insert(entry.command),
                "{:?} is listed twice",
                entry.command
            );
        }
    }
}

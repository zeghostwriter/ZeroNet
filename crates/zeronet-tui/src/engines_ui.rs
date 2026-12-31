//! Ratatui Engines view exposing `Auto` + 25 visible manual engines + smart options.

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Paragraph, Wrap};
use ratatui::Frame;
use zero_engines::{EngineBundleConfig, EngineId, EngineMeta, SupportTier};

use crate::theme::Theme;

/// Local UI state for the terminal Engines tab.
#[derive(Debug, Clone)]
pub struct EnginesUiState {
    pub bundle: EngineBundleConfig,
    pub selected_row: usize,
    pub show_auto_options: bool,
    pub scroll: usize,
    catalog: Vec<EngineMeta>,
}

impl Default for EnginesUiState {
    fn default() -> Self {
        let catalog = EngineId::CONCRETE
            .into_iter()
            .map(EngineId::meta)
            .filter(|m| m.folded_under.is_none())
            .collect();
        Self {
            bundle: EngineBundleConfig::default(),
            selected_row: 0,
            show_auto_options: false,
            scroll: 0,
            catalog,
        }
    }
}

impl EnginesUiState {
    pub fn visible_engines(&self) -> &[EngineMeta] {
        &self.catalog
    }

    pub fn move_selection(&mut self, delta: isize) {
        if self.catalog.is_empty() {
            return;
        }
        let max = self.catalog.len().saturating_sub(1) as isize;
        self.selected_row = (self.selected_row as isize + delta).clamp(0, max) as usize;
    }

    pub fn select_current(&mut self) {
        if let Some(meta) = self.catalog.get(self.selected_row) {
            self.bundle.selected_engine = meta.id;
            self.bundle.auto.enabled = false;
        }
    }

    pub fn toggle_auto(&mut self) {
        self.bundle.auto.enabled = !self.bundle.auto.enabled;
        if self.bundle.auto.enabled {
            self.bundle.selected_engine = EngineId::Auto;
        }
    }

    pub fn toggle_auto_options(&mut self) {
        self.show_auto_options = !self.show_auto_options;
    }

    pub fn auto_preview(&self) -> String {
        self.bundle
            .auto
            .order
            .iter()
            .filter(|id| self.bundle.auto.included.contains(id))
            .take(4)
            .map(|id| id.meta().title)
            .collect::<Vec<_>>()
            .join(" → ")
    }
}

/// Render the `Engines` workspace pane (`Auto` hero card + 25 visible manual rows + tools).
pub fn render_engines_panel(frame: &mut Frame, area: Rect, theme: &Theme, state: &mut EnginesUiState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5),
            Constraint::Min(8),
            Constraint::Length(4),
        ])
        .split(area);

    // 1. Highlighted Auto hero card.
    let auto_mark = if state.bundle.auto.enabled { "●" } else { "○" };
    let preview = state.auto_preview();
    let auto_lines = vec![
        Line::from(vec![
            Span::styled(
                format!(" {auto_mark} Auto "),
                Style::default()
                    .fg(theme.accent_bright)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("[Recommended]  ", Style::default().fg(theme.ok)),
            Span::styled(
                if state.bundle.auto.enabled { "ACTIVE" } else { "MANUAL" },
                Style::default().fg(theme.muted),
            ),
        ]),
        Line::from(Span::styled(
            format!(" Order: {preview} …  (30 engines, 25 manual + 5 folded)"),
            Style::default().fg(theme.muted),
        )),
        Line::from(Span::styled(
            format!(
                " Smart: mem={} race={} learn={} reconnect={} failover={} rotate={}",
                on_off(state.bundle.auto.network_memory),
                on_off(state.bundle.auto.smart_race),
                on_off(state.bundle.auto.learn_order),
                on_off(state.bundle.auto.auto_reconnect),
                on_off(state.bundle.auto.failover),
                on_off(state.bundle.auto.exit_rotation),
            ),
            Style::default().fg(theme.text),
        )),
    ];
    let auto_block = Block::default()
        .title(" Engines · Auto order & options ")
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(if state.bundle.auto.enabled {
            theme.accent_bright
        } else {
            theme.border
        }));
    frame.render_widget(Paragraph::new(auto_lines).block(auto_block), chunks[0]);

    // 2. Manual selection rows (25 visible engines).
    let list_block = Block::default()
        .title(" Manual selection (25 visible · Enter select · a Auto · o Options) ")
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(theme.border));
    let inner_h = chunks[1].height.saturating_sub(2) as usize;
    if inner_h > 0 {
        if state.selected_row < state.scroll {
            state.scroll = state.selected_row;
        } else if state.selected_row >= state.scroll + inner_h {
            state.scroll = state.selected_row + 1 - inner_h;
        }
    }
    let mut rows = Vec::new();
    for (idx, meta) in state
        .catalog
        .iter()
        .enumerate()
        .skip(state.scroll)
        .take(inner_h.max(1))
    {
        let focused = idx == state.selected_row;
        let chosen = !state.bundle.auto.enabled && state.bundle.selected_engine == meta.id;
        let radio = if chosen { "●" } else { "○" };
        let tier_tag = match meta.support_tier {
            SupportTier::BridgeAdapter => " [Bridge]",
            SupportTier::NativeChain => " [Chain]",
            SupportTier::NativeFull => "",
        };
        let style = if focused {
            Style::default()
                .bg(theme.surface)
                .fg(theme.accent_bright)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(theme.text)
        };
        rows.push(Line::from(vec![
            Span::styled(format!(" {radio} {:<16}", meta.title), style),
            Span::styled(format!("{tier_tag:<9}"), Style::default().fg(theme.warn)),
            Span::styled(meta.subtitle, Style::default().fg(theme.muted)),
        ]));
    }
    frame.render_widget(
        Paragraph::new(rows).block(list_block).wrap(Wrap { trim: true }),
        chunks[1],
    );

    // 3. Smart & Tools strip.
    let tools = vec![
        Line::from(Span::styled(
            " Smart & Tools:  Flux (smart route race)  ·  Clean IP scanner  ·  Game DNS (:10853)",
            Style::default().fg(theme.text),
        )),
        Line::from(Span::styled(
            format!(
                " Direct preset: {}  ·  Outline prefix: {}  ·  Opera region: {}  ·  Folded chains: warp_psiphon, direct_tor, direct_psiphon, direct_urnetwork, unbounded",
                state.bundle.direct_preset,
                state.bundle.outline_prefix,
                state.bundle.opera_region,
            ),
            Style::default().fg(theme.muted),
        )),
    ];
    let tools_block = Block::default()
        .title(" Smart & Tools ")
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(theme.border));
    frame.render_widget(Paragraph::new(tools).block(tools_block), chunks[2]);
}

fn on_off(v: bool) -> &'static str {
    if v {
        "on"
    } else {
        "off"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    #[test]
    fn renders_auto_card_and_25_manual_engines() {
        let mut state = EnginesUiState::default();
        assert_eq!(state.visible_engines().len(), 25);
        state.move_selection(3);
        state.select_current();
        assert!(!state.bundle.auto.enabled);
        assert_eq!(state.bundle.selected_engine, state.visible_engines()[3].id);

        let backend = TestBackend::new(110, 32);
        let mut terminal = Terminal::new(backend).unwrap();
        let theme = Theme::default();
        terminal
            .draw(|frame| render_engines_panel(frame, frame.area(), &theme, &mut state))
            .unwrap();
        let buf = terminal.backend().buffer().clone();
        let joined: String = buf.content().iter().map(|c| c.symbol()).collect();
        assert!(joined.contains("Auto"));
        assert!(joined.contains("V2 Multi"));
        assert!(joined.contains("Smart & Tools"));
        assert!(joined.contains("Game DNS"));
    }
}
